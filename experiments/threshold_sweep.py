"""Validation-selected threshold sweep; reuse verified scores, never refit a model."""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import shutil

import numpy as np

from experiments.common import ROOT, append_jsonl, environment, new_run, sha256, write_json
from experiments.model import metrics, plain_score, split_users, transform
from experiments.workload import WorkloadConfig, generate, manifest as workload_manifest


def read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line]


def sweep(rows, thresholds):
    if not rows or {r["label"] for r in rows} != {0, 1}:
        raise ValueError("each evaluated split must contain both classes")
    if len({r["sample_key"] for r in rows}) != len(rows):
        raise ValueError("duplicate sample keys would inflate classification n")
    return [metrics([r["label"] for r in rows], [r["score"] for r in rows], t) for t in thresholds]


def select_threshold(validation_table):
    """Only validation metrics enter this deterministic selection function."""
    usable = [r for r in validation_table if r["f1"] is not None]
    if not usable:
        raise ValueError("no defined validation F1")
    return max(usable, key=lambda r: (r["f1"], r["precision"] if r["precision"] is not None else -1, r["threshold"]))


def validate_config(config):
    protocols = {"threshold-sweep-v1-2026-12-07": (list(range(50,31,-1)), "threshold-sweep-v1"),
                 "threshold-sweep-v2-full-2026-12-07": (list(range(1,100)), "threshold-sweep-v2")}
    if config.get("protocol") not in protocols:
        raise ValueError("unsupported frozen threshold protocol")
    grid, prefix = protocols[config["protocol"]]
    if (config.get("threshold_cents") != grid or config.get("selection_split") != "validation"
            or config.get("selection_metric") != "f1"
            or config.get("tie_break") != ["precision_descending", "threshold_descending"]):
        raise ValueError("grid / validation selection differs from frozen protocol")
    return prefix


def format_metric(value, spec=".6f"):
    return "NA" if value is None else format(value, spec)


def csv_write(path, rows):
    rows = list(rows)
    if not rows:
        raise ValueError("refuse empty CSV evidence")
    with Path(path).open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def metric_rows(table, **extra):
    for row in table:
        tn, fp = row["confusion_matrix"][0]
        fn, tp = row["confusion_matrix"][1]
        yield {**extra, **{k: v for k, v in row.items() if k != "confusion_matrix"}, "tn": tn, "fp": fp, "fn": fn, "tp": tp}


def verified_plaintext(model_run, model_name):
    source = json.loads((model_run / "manifest.json").read_text(encoding="utf-8"))
    if source["status"] != "complete":
        raise ValueError("source model run incomplete")
    for name in [model_name + ".json", "predictions.jsonl"]:
        if sha256(model_run / name) != source["artifacts"][name]:
            raise ValueError("source artifact hash mismatch: " + name)
    model = json.loads((model_run / (model_name + ".json")).read_text(encoding="utf-8"))
    if model["training_config"] != source["config"] or model["scaler_fit"] != "train_only":
        raise ValueError("model provenance / scaler contract mismatch")
    cfg = WorkloadConfig(**source["config"]["workload"])
    events = generate(cfg)
    if workload_manifest(cfg, events)["sha256"] != source["workload"]["sha256"]:
        raise ValueError("regenerated workload hash mismatch")
    parts = split_users(events, source["config"]["split_seed"])
    if {k: [r["sample_key"] for r in v] for k, v in parts.items()} != source["split_members"]:
        raise ValueError("regenerated split differs from original")
    rows = [r for r in read_jsonl(model_run / "predictions.jsonl")
            if r["model"] == model_name and r["split"] in {"validation", "test"}]
    for split in ["validation", "test"]:
        subset = [r for r in rows if r["split"] == split]
        if {r["sample_key"] for r in subset} != set(source["split_members"][split]):
            raise ValueError("score export does not cover fixed split")
        lookup = {r["sample_key"]: r for r in parts[split]}
        for row in subset:
            event = lookup[row["sample_key"]]
            if row["label"] != event["label"] or row["group_key"] != f"synthetic-group-{event['user_id']}":
                raise ValueError("row/label/group mapping mismatch")
            score = plain_score(transform(event, model), model)
            if not math.isclose(score, row["score"], rel_tol=0, abs_tol=1e-12):
                raise ValueError("stored score differs from frozen JSON model")
        sweep(subset, [.5])  # Validate uniqueness, finite scores and two classes.
    return model, source, rows


def paired_scores(run_names, model_sha, features):
    exports, sources = [], {}
    first_samples = None
    for name in run_names:
        path = ROOT / "results/raw" / name
        m = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
        if m["status"] != "complete" or m["model_sha256"] != model_sha:
            raise ValueError("paired CKKS source is incomplete or uses a different model")
        if first_samples is None:
            first_samples = m["sample_keys"]
        if m["sample_keys"] != first_samples or m["config"]["repeats"] != 1:
            raise ValueError("repeated CKKS runs must use the same unique rows")
        if sha256(path / "attempts.jsonl") != m["artifact_sha256"]["attempts.jsonl"]:
            raise ValueError("paired attempt hash mismatch")
        rows = [r for r in read_jsonl(path / "attempts.jsonl") if r["temperature"] == "steady"]
        for mode in ["plaintext", "ckks"]:
            selected = [r for r in rows if r["requested_mode"] == mode]
            if len(selected) != len(first_samples) or {r["sample_key"] for r in selected} != set(first_samples):
                raise ValueError("missing or duplicate paired attempts")
        for row in rows:
            if row["attempt"] != 1 or row["status"] != "success" or row["fallback"]:
                raise ValueError("source contains failed/fallback attempts; do not silently exclude them")
            if row["requested_mode"] == "ckks" and set(row["encrypted_fields"]) != set(features):
                raise ValueError("CKKS main comparison requires full feature encryption")
            exports.append({"run_key": name, "sample_key": row["sample_key"], "group_key": row["group_key"],
                            "mode": row["requested_mode"], "label": row["label"], "score": row["score"],
                            "attempt": row["attempt"], "status": row["status"], "fallback": False})
        sources[name] = {"manifest_sha256": sha256(path / "manifest.json"), "attempts_sha256": sha256(path / "attempts.jsonl")}
    return exports, sources


def paired_tables(rows, run_names, thresholds):
    output = []
    for name in run_names:
        mode_rows = {mode: [r for r in rows if r["run_key"] == name and r["mode"] == mode] for mode in ["plaintext", "ckks"]}
        plain = {r["sample_key"]: r for r in mode_rows["plaintext"]}
        for other in mode_rows["ckks"]:
            if other["label"] != plain[other["sample_key"]]["label"] or other["group_key"] != plain[other["sample_key"]]["group_key"]:
                raise ValueError("paired ground truth differs")
        tables = {mode: sweep(values, thresholds) for mode, values in mode_rows.items()}
        for index, threshold in enumerate(thresholds):
            disagreements = sum(int(r["score"] >= threshold) != int(plain[r["sample_key"]]["score"] >= threshold)
                                for r in mode_rows["ckks"])
            output.append({"run_key": name, "threshold": threshold, "unique_rows": len(plain), "disagreements": disagreements,
                           "agreement_rate": 1 - disagreements/len(plain), "plaintext": tables["plaintext"][index], "ckks": tables["ckks"][index]})
    return output


def build(config_path, output=ROOT / "results/threshold-sweep"):
    config_path = Path(config_path).resolve()
    config = json.loads(config_path.read_text(encoding="utf-8"))
    prefix = validate_config(config)
    run = new_run(output, prefix)
    info = {"schema_version": 1, "status": "running", "created_at": datetime.now(timezone(timedelta(hours=8))).isoformat(),
            "config": config, "config_sha256": sha256(config_path), "environment": environment(),
            "protocol_document": config.get("protocol_document", "docs/research/threshold-sweep-protocol.md"),
            "protocol_sha256": sha256(ROOT / config.get("protocol_document", "docs/research/threshold-sweep-protocol.md")),
            "command": ["python", "-m", "experiments.run", "threshold-sweep", "--config", config_path.relative_to(ROOT).as_posix()],
            "scope": "synthetic sessions; fixed models and splits; score reuse only, no new HE timing; no deployment default change"}
    write_json(run / "manifest.json", info)
    try:
        source_dir = run / "source"
        source_dir.mkdir()
        shutil.copyfile(config_path, run / "config.json")
        model_run = ROOT / "results/raw" / config["source_model_run"]
        model, source, rows = verified_plaintext(model_run, config["model_name"])
        for origin, dest in [(model_run / "manifest.json", "model-manifest.json"),
                             (model_run / (config["model_name"] + ".json"), "model.json")]:
            shutil.copyfile(origin, source_dir / dest)
        info["source_model_manifest_sha256"] = sha256(model_run / "manifest.json")
        info["source_full_predictions_sha256"] = sha256(model_run / "predictions.jsonl")
        with (source_dir / "plaintext-scores.jsonl").open("x", encoding="utf-8") as stream:
            for row in rows:
                append_jsonl(stream, row)
        thresholds = [t / 100 for t in config["threshold_cents"]]
        validation = sweep([r for r in rows if r["split"] == "validation"], thresholds)
        chosen = select_threshold(validation)
        # Persist the validation-only decision before evaluating the test grid.
        write_json(run / "selection.json", {"selection_split": "validation", "objective": "max F1; ties precision then larger threshold",
                                           "threshold": chosen["threshold"], "validation_metrics": chosen,
                                           "not_a_deployment_change": True})
        test = sweep([r for r in rows if r["split"] == "test"], thresholds)
        csv_write(run / "plaintext-validation.csv", metric_rows(validation, split="validation"))
        csv_write(run / "plaintext-test.csv", metric_rows(test, split="test"))
        csv_write(run / "plaintext-decisions.csv", ({"split": r["split"], "sample_key": r["sample_key"], "label": r["label"],
                  "score": r["score"], "threshold": t, "prediction": int(r["score"] >= t)} for r in rows for t in thresholds))
        paired, sources = paired_scores(config["paired_ckks_runs"], sha256(source_dir / "model.json"), model["features"])
        with (source_dir / "paired-scores.jsonl").open("x", encoding="utf-8") as stream:
            for row in paired:
                append_jsonl(stream, row)
        ckks = paired_tables(paired, config["paired_ckks_runs"], thresholds)
        ckks_csv = []
        for r in ckks:
            for mode in ["plaintext", "ckks"]:
                ckks_csv.extend(metric_rows([r[mode]], run_key=r["run_key"], mode=mode,
                                           disagreements=r["disagreements"], agreement_rate=r["agreement_rate"]))
        csv_write(run / "paired-all-runs.csv", ckks_csv)
        csv_write(run / "paired-decisions.csv", ({"run_key": r["run_key"], "sample_key": r["sample_key"], "mode": r["mode"],
                  "label": r["label"], "score": r["score"], "threshold": t, "prediction": int(r["score"] >= t)} for r in paired for t in thresholds))
        primary = [r for r in ckks if r["run_key"] == config["paired_ckks_runs"][0]]
        baseline = next(r for r in test if r["threshold"] == .5)
        selected = next(r for r in test if r["threshold"] == chosen["threshold"])
        summary = {"protocol": config["protocol"], "thresholds": thresholds, "selection": {"split": "validation", "metric": "f1", "threshold": chosen["threshold"]},
                   "validation": validation, "test": test, "baseline_test": baseline, "selected_test": selected,
                   "delta_test": {name: selected[name]-baseline[name] if selected[name] is not None and baseline[name] is not None else None for name in ["precision", "recall", "f1", "accuracy"]},
                   "selected_at_boundary": chosen["threshold"] in [thresholds[0], thresholds[-1]],
                   "paired_primary_run": config["paired_ckks_runs"][0], "paired_primary": primary,
                   "paired_all_runs": ckks, "independent_test_rows": len([r for r in rows if r["split"] == "test"]),
                   "independent_ckks_test_rows": primary[0]["unique_rows"],
                   "limitations": ["synthetic application sessions, not real IDS validation", "test set previously reported; exploratory re-evaluation",
                                   "threshold selected on exact-sigmoid validation scores, not on CKKS validation",
                                   "CKKS cubic raw scores retained without clipping; no newly encrypted samples or latency measurements",
                                   "model/scaler and historical 0.5 baseline unmodified; only range-limited recommendation"]}
        write_json(run / "summary.json", summary)
        plots(run, summary)
        report(run, summary)
        write_json(run / "recommended-threshold.json", {"model_sha256": sha256(source_dir / "model.json"),
            "threshold": chosen["threshold"], "selected_on": "validation", "metric": "F1",
            "score_semantics": "exact sigmoid", "status": "research recommendation; not applied to deployed or historical models",
            "source_summary": "summary.json"})
        info.update(status="complete", source_ckks=sources, selected_threshold=chosen["threshold"],
                    artifacts_sha256={p.relative_to(run).as_posix(): sha256(p) for p in sorted(run.rglob("*")) if p.is_file() and p.name != "manifest.json"})
        write_json(run / "manifest.json", info)
    except Exception as exc:
        info.update(status="failed", reason_code=type(exc).__name__)
        write_json(run / "manifest.json", info)
        raise
    return run


def plots(run, summary):
    os.environ.setdefault("MPLCONFIGDIR", str(ROOT / ".research-runtime/matplotlib"))
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False})
    thresholds = summary["thresholds"]
    increasing = thresholds[0] < thresholds[-1]
    limits = (min(thresholds)-.005, max(thresholds)+.005)
    if not increasing:
        limits = limits[::-1]
    ticks = sorted(set([min(thresholds), max(thresholds), *[t/100 for t in range(10,100,10) if min(thresholds) <= t/100 <= max(thresholds)]]))
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))
    for ax, split in zip(axes, ["validation", "test"]):
        values = summary[split]
        for metric, color in [("precision", "#167c80"), ("recall", "#c25b27"), ("f1", "#375d8a")]:
            ax.plot(thresholds, [np.nan if r[metric] is None else r[metric] for r in values], "o-", markersize=3, label=metric, color=color)
        ax.axvline(summary["selection"]["threshold"], linestyle="--", color="#555", label="validation-selected")
        ax.set(xlim=limits, xticks=ticks, ylim=(0, 1), xlabel="Decision threshold", ylabel="Score",
               title=f"Synthetic {split} · {values[0]['n']} unique sessions")
        ax.grid(alpha=.2); ax.legend(fontsize=9)
    fig.tight_layout()
    for ext in ["png", "svg"]:
        fig.savefig(run / f"precision-recall-f1.{ext}", dpi=220, bbox_inches="tight")
    plt.close(fig)
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))
    values = summary["paired_primary"]
    for ax, mode in zip(axes, ["plaintext", "ckks"]):
        for metric, color in [("precision", "#167c80"), ("recall", "#c25b27"), ("f1", "#375d8a")]:
            ax.plot(thresholds, [np.nan if r[mode][metric] is None else r[mode][metric] for r in values], "o-", markersize=3, label=metric, color=color)
        ax.axvline(summary["selection"]["threshold"], linestyle="--", color="#555")
        ax.set(xlim=limits, xticks=ticks, ylim=(0, 1), xlabel="Raw score decision threshold", ylabel="Score",
               title=f"{mode} · same {summary['independent_ckks_test_rows']} unique test sessions")
        ax.grid(alpha=.2); ax.legend(fontsize=9)
    fig.tight_layout()
    for ext in ["png", "svg"]:
        fig.savefig(run / f"paired-precision-recall-f1.{ext}", dpi=220, bbox_inches="tight")
    plt.close(fig)


def report(run, summary):
    def table(rows):
        return "\n".join(f"| {r['threshold']:.2f} | {format_metric(r['precision'])} | {format_metric(r['recall'])} | {format_metric(r['f1'])} | {format_metric(r['false_positive_rate'])} | {r['confusion_matrix']} |" for r in rows)
    count = len(summary["thresholds"])
    low, high = min(summary["thresholds"]), max(summary["thresholds"])
    selected = summary["selection"]["threshold"]
    pair = next(r for r in summary["paired_primary"] if r["threshold"] == selected)
    text = f'''# 閾值掃描{low:.2f}至{high:.2f}：完整量測結果

Run `{run.name}`。固定原with_user_id模型與scaler，{count}個閾值、步長0.01。分類為raw score >= threshold。這是既有合成session分數的再評估，不是重新訓練或新HE效能實驗。分母為零的Precision保存null／CSV空值／此表NA，不刪除該點。

**驗證集F1最高的閾值：{selected:.2f}。** 同分取Precision較高、再取較高閾值。selection.json先於test掃描寫出；沒有用test挑選。最佳落在搜尋邊界：{summary['selected_at_boundary']}，只稱本範圍內最佳。

## 驗證集（607個固定sessions，供選擇）

| Threshold | Precision | Recall | F1 | FPR | CM [[TN,FP],[FN,TP]] |
|---|---:|---:|---:|---:|---|
{table(summary['validation'])}

## 測試集（595個固定sessions，僅評估）

| Threshold | Precision | Recall | F1 | FPR | CM [[TN,FP],[FN,TP]] |
|---|---:|---:|---:|---:|---|
{table(summary['test'])}

基線與selected的精確差值見summary.json delta_test。完整CSV另含Accuracy／FNR／TP／FP／FN／TN及閾值不變的ROC-AUC／AP。

## 真CKKS既有配對的再評估

第一正式run `{summary['paired_primary_run']}` 的96個相同test rows：selected={selected:.2f}時，明文Precision={format_metric(pair['plaintext']['precision'])}／Recall={format_metric(pair['plaintext']['recall'])}／F1={format_metric(pair['plaintext']['f1'])}；CKKS Precision={format_metric(pair['ckks']['precision'])}／Recall={format_metric(pair['ckks']['recall'])}／F1={format_metric(pair['ckks']['f1'])}；分類分歧{pair['disagreements']}/96。其他4個run只檢查穩定性，不能加成480個獨立分類樣本。每個run的{count}點均保存於paired-all-runs.csv／summary.json。

CKKS score為encrypted cubic解密值，明文為精確sigmoid，兩者threshold語意不保證等價。原始超界值保留、不clip；無新加密、無新latency測量。推薦值只依明文validation選出，不稱CKKS最優或自動部署。

## 可追溯檔案與限制

- config.json、manifest.json：固定規格、命令、環境、Git/source/data/model hashes與所有artifact hashes。
- source/model.json、model-manifest.json、plaintext-scores.jsonl、paired-scores.jsonl：本次完整數值輸入，只含自有合成資料，無key／context／ciphertext body或歷史未知授權CSV。
- plaintext-validation.csv、plaintext-test.csv、paired-all-runs.csv：完整{count}點指標。
- plaintext-decisions.csv、paired-decisions.csv：所有樣本在所有threshold的決策，可核對混淆矩陣。
- selection.json、recommended-threshold.json：驗證集選擇與研究推薦，原model threshold=0.5未覆寫。
- PNG220dpi／SVG：由上述實際數據產生的曲線。

test已在前期研究使用，此次是探索性重用，不能稱全新確認集。Precision與Recall通常有取捨；F1為本次預先選定的平衡目標，不等同特定部署的最小成本。資料是合成應用事件，不外推真實企業入侵偵測。
'''
    (run / "README.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="experiments/configs/threshold-sweep-v1.json")
    args = parser.parse_args()
    print(build(args.config))
