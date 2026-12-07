"""Verify complete sweep artifacts and report a clearly labelled post-hoc test peak.

This does not revise the frozen validation selection or the original sweep run.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

from experiments.common import ROOT, new_run, sha256, write_json
from experiments.threshold_sweep import format_metric, paired_tables, read_jsonl, select_threshold, sweep


def verify_decisions(path, expected):
    groups = defaultdict(Counter)
    count = 0
    with path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            label, prediction = int(row["label"]), int(row["prediction"])
            threshold, score = float(row["threshold"]), float(row["score"])
            if prediction != int(score >= threshold):
                raise ValueError("decision does not match raw score >= threshold")
            key = (row["split"], threshold) if "split" in row else (row["run_key"], row["mode"], threshold)
            groups[key][label, prediction] += 1
            count += 1
    if set(groups) != set(expected):
        raise ValueError("decision groups do not match all expected thresholds")
    for key, wanted in expected.items():
        actual = groups[key]
        cm = [[actual[0,0], actual[0,1]], [actual[1,0], actual[1,1]]]
        if cm != wanted:
            raise ValueError("confusion matrix does not match per-row decisions")
    return count


def build(run_path, junit_path, *, update_docs=True):
    run_path = Path(run_path).resolve()
    summary = json.loads((run_path / "summary.json").read_text(encoding="utf-8"))
    manifest = json.loads((run_path / "manifest.json").read_text(encoding="utf-8"))
    if manifest["status"] != "complete":
        raise ValueError("sweep did not complete")
    for relative, expected in manifest["artifacts_sha256"].items():
        if sha256(run_path / relative) != expected:
            raise ValueError("sweep artifact hash mismatch: " + relative)
    # These exports are published with the study. Rebuilding every curve must
    # not require the original Git-ignored raw folders or retraining.
    scores = read_jsonl(run_path / "source/plaintext-scores.jsonl")
    for split in ["validation", "test"]:
        rebuilt = sweep([r for r in scores if r["split"] == split], summary["thresholds"])
        if rebuilt != summary[split]:
            raise ValueError("published scores do not reproduce the plaintext table")
    paired = paired_tables(read_jsonl(run_path / "source/paired-scores.jsonl"),
                           manifest["config"]["paired_ckks_runs"], summary["thresholds"])
    if paired != summary["paired_all_runs"]:
        raise ValueError("published paired scores do not reproduce all CKKS tables")
    if select_threshold(summary["validation"])["threshold"] != summary["selection"]["threshold"]:
        raise ValueError("validation selection differs from frozen rule")
    expected = {(split, row["threshold"]): row["confusion_matrix"] for split in ["validation", "test"] for row in summary[split]}
    plain_count = verify_decisions(run_path / "plaintext-decisions.csv", expected)
    expected = {(row["run_key"], mode, row["threshold"]): row[mode]["confusion_matrix"]
                for row in summary["paired_all_runs"] for mode in ["plaintext", "ckks"]}
    paired_count = verify_decisions(run_path / "paired-decisions.csv", expected)
    selected = summary["selection"]["threshold"]
    # Post-hoc descriptive argmax, explicitly separate from validation selection.
    peak = select_threshold(summary["test"])  # Same tie rule; descriptive test peak only.
    count = len(summary["thresholds"])
    low, high = min(summary["thresholds"]), max(summary["thresholds"])
    protocol_doc = manifest.get("protocol_document", "docs/research/threshold-sweep-protocol.md")
    protocol_name = Path(protocol_doc).name
    junit_path = Path(junit_path)
    root = ET.parse(junit_path).getroot()
    cases = list(root.iter("testcase"))
    if list(root.iter("failure")) or list(root.iter("error")) or list(root.iter("skipped")) or not cases:
        raise ValueError("test evidence is not a passing suite")
    output = new_run(ROOT / "results/threshold-sweep-analysis", "threshold-readout")
    info = {"schema_version": 1, "status": "PASS", "created_at": datetime.now(timezone(timedelta(hours=8))).isoformat(),
            "source_run": run_path.name, "source_manifest_sha256": sha256(run_path / "manifest.json"),
            "validation_selected_threshold": selected, "validation_selected_test_metrics": summary["selected_test"],
            "posthoc_test_peak_threshold": peak["threshold"], "posthoc_test_peak_metrics": peak,
            "posthoc_scope": "descriptive best on previously observed test grid, not an unbiased threshold selection or deployment claim",
            "baseline_test_metrics": summary["baseline_test"],
            "verification": {"sweep_files_hash_checked": len(manifest["artifacts_sha256"]),
                             "all_tables_rebuilt_from_published_score_exports": True,
                             "plaintext_decisions_checked": plain_count, "paired_decisions_checked": paired_count,
                             "tests_passed": len(cases), "junit_sha256": sha256(junit_path)},
            "readout_source_sha256": sha256(Path(__file__))}
    write_json(output / "readout.json", info)
    shutil.copyfile(junit_path, output / "test-results.xml")
    source_folder = output / "source-ckks-manifests"
    for name, hashes in manifest["source_ckks"].items():
        original = ROOT / "results/raw" / name / "manifest.json"
        if original.is_file():
            if sha256(original) != hashes["manifest_sha256"]:
                raise ValueError("original CKKS manifest changed")
            source_folder.mkdir(exist_ok=True)
            shutil.copyfile(original, source_folder / (name + ".json"))
    write_json(output / "research-threshold-candidates.json", {
        "model_sha256": sha256(run_path / "source/model.json"),
        "validation_selected": {"threshold": selected, "score_semantics": "exact sigmoid", "objective": "validation F1"},
        "exploratory_test_peak": {"threshold": peak["threshold"], "score_semantics": "exact sigmoid", "objective": "post-hoc test F1; biased descriptive peak"},
        "deployment_applied": False, "original_model_threshold": .5})
    compare_thresholds = list(dict.fromkeys([.5, .38, .32, peak["threshold"], selected]))
    compare = [next(r for r in summary["test"] if r["threshold"] == t) for t in compare_thresholds]
    rows = "\n".join(f"| {r['threshold']:.2f} | {format_metric(r['precision'],'.2%')} | {format_metric(r['recall'],'.2%')} | {format_metric(r['f1'])} | {format_metric(r['accuracy'],'.2%')} | {r['confusion_matrix']} |" for r in compare)
    paired_rows = []
    for threshold in compare_thresholds:
        r = next(r for r in summary["paired_primary"] if r["threshold"] == threshold)
        paired_rows.append(f"| {threshold:.2f} | {format_metric(r['plaintext']['precision'],'.2%')} / {format_metric(r['plaintext']['recall'],'.2%')} | {format_metric(r['ckks']['precision'],'.2%')} / {format_metric(r['ckks']['recall'],'.2%')} | {r['disagreements']} / {r['unique_rows']} |")
    text = f'''# 閾值掃描結果：{low:.2f}至{high:.2f}（{count}點）

來源run：`{run_path.name}`。本報告是完成掃描後的衍生解讀，不覆寫原run或改動validation選擇。完整{2*count}列（兩集合×{count}閾值）指標表、{plain_count+paired_count}筆逐閾值決策與所有輸入都保存在來源run。

**本測試表中，Precision／Recall以F1平衡的最高值是閾值{peak['threshold']:.2f}。** 這是觀察完test曲線後的描述性最高值，不能把同份test的結果當無偏泛化驗證。

**量測前固定的validation選擇則是{selected:.2f}。** 它的selection.json在彙整test前已寫出，仍完整保留。兩者不同正是切分不確定性的證據，不能事後改宣稱validation選出test最好的點。原模型／系統default0.5未覆寫；候選設定檔標明score語意與用途。

## 595筆合成test sessions對照

| Threshold | Precision | Recall | F1 | Accuracy | CM [[TN,FP],[FN,TP]] |
|---|---:|---:|---:|---:|---|
{rows}

表列原基線、前輪0.38／0.32與本輪test事後最高F1／validation選擇，相同threshold只列一次。採每步0.01，不重新訓練模型，不改資料或scaler。提高Recall伴隨更多FP／較低Precision，不能稱所有指標同時改善；真實部署成本未定義。分母為零的Precision在JSON為null、CSV空值、報告NA，{count}點均保留。

## 96筆相同配對的CKKS補充

| Threshold | Plain Precision / Recall | CKKS Precision / Recall | 分類分歧 |
|---|---:|---:|---:|
{chr(10).join(paired_rows)}

這裡重用既有真CKKS分數，不是新加密或延遲實驗。5個run對同96rows的完整{count}點皆保存，不加成480個獨立樣本。CKKS是raw cubic，明文為精確sigmoid；不能直接保證同threshold有同語意或稱同樣最優。超界值未clip。

## 驗證與保存

完整套件 **{len(cases)} passed**。已核對來源run全部artifact hashes，從公開source score exports重算全部明文與CKKS指標表，再從CSV逐列score重建{plain_count}筆明文decision、{paired_count}筆配對decision，與所有{2*count}組明文及{2*len(manifest['config']['paired_ckks_runs'])*count}組paired metrics的CM相符。重建曲線不依賴Git-ignored舊raw資料夾或重新訓練。精確數值、原始分數、模型JSON、config、source manifest、selection、兩組PNG／SVG、逐點CSV均保存。

- [完整掃描報告](../../results/threshold-sweep/{run_path.name}/README.md)
- [完整測試集{count}點CSV](../../results/threshold-sweep/{run_path.name}/plaintext-test.csv)
- [完整驗證集{count}點CSV](../../results/threshold-sweep/{run_path.name}/plaintext-validation.csv)
- [來源manifest](../../results/threshold-sweep/{run_path.name}/manifest.json)
- [本次衍生解讀與獨立核對](../../results/threshold-sweep-analysis/{output.name}/readout.json)
- [候選閾值設定](../../results/threshold-sweep-analysis/{output.name}/research-threshold-candidates.json)
- [預定方法]({protocol_name})

資料為自有合成應用sessions，test也已用於前期報告，此為探索性再評估，不代表真實企業IDS精度。既有0.5研究報告與模型保留，未用門檻調整改寫過去結果。
'''
    report_name = "threshold-sweep-full-results.md" if count == 99 else "threshold-sweep-results.md"
    if update_docs:
        (ROOT / "docs/research" / report_name).write_text(text, encoding="utf-8")
    archive_text = text.replace("../../results/", "../../../results/").replace(f"({protocol_name})", f"(../../../{protocol_doc})")
    (output / "REPORT.md").write_text(archive_text, encoding="utf-8")
    write_json(output / "manifest.json", {"status": "complete", "source_manifest_sha256": info["source_manifest_sha256"],
        "artifacts_sha256": {p.relative_to(output).as_posix(): sha256(p) for p in output.rglob("*") if p.is_file()}})
    return output


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run", required=True)
    p.add_argument("--junit", required=True)
    p.add_argument("--no-update-docs", action="store_true", help="Verify/rebuild without changing the published documentation")
    a = p.parse_args()
    print(build(a.run, a.junit, update_docs=not a.no_update_docs))
