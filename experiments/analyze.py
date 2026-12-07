"""Rebuild statistics, export scientific figures and an offline HTML dashboard."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import html
import json
import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", str(Path(__file__).resolve().parents[1] / ".research-runtime/matplotlib"))
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import precision_recall_curve, roc_curve

from experiments.common import ROOT, new_run, sha256, write_json
from experiments.model import metrics, transform
from experiments.workload import WorkloadConfig, generate


def read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line]


def describe(values):
    a = np.asarray(values, dtype=float)
    if not len(a):
        return {"n": 0}
    result = {"n": len(a), "mean": float(np.mean(a)), "median": float(np.median(a)),
              "sample_sd": float(np.std(a, ddof=1)) if len(a) > 1 else None,
              "iqr": float(np.percentile(a, 75)-np.percentile(a, 25)),
              "min": float(a.min()), "max": float(a.max())}
    if len(a) >= 100:
        result["p95"] = float(np.percentile(a, 95))
    if len(a) >= 1000:
        result["p99"] = float(np.percentile(a, 99))
    return result


def mean_ci(values, seed=44, draws=2000):
    a = np.asarray(values, dtype=float)
    if len(a) < 5:
        return None
    means = np.random.default_rng(seed).choice(a, size=(draws, len(a)), replace=True).mean(axis=1)
    return np.quantile(means, [.025, .975]).tolist()


def cluster_classification_ci(rows, seed=44, draws=2000):
    grouped = defaultdict(lambda: np.zeros(4))
    for row in rows:
        # indices TN,FP,FN,TP
        grouped[row["group_key"]][2*row["label"] + int(row["score"] >= .5)] += 1
    if len(grouped) < 10:
        return None
    a = np.asarray(list(grouped.values()))
    totals = a[np.random.default_rng(seed).integers(len(a), size=(draws, len(a)))].sum(axis=1)
    tn, fp, fn, tp = totals.T
    with np.errstate(divide="ignore", invalid="ignore"):
        values = {"accuracy": (tn+tp)/(tn+fp+fn+tp), "recall": tp/(tp+fn), "f1": 2*tp/(2*tp+fp+fn)}
    return {"resampling_unit": "synthetic_user", "groups": len(grouped), "draws": draws,
            **{k: np.nanquantile(v, [.025, .975]).tolist() for k, v in values.items()}}


def verify_artifacts(path, manifest, field):
    for filename, expected in manifest[field].items():
        if sha256(path / filename) != expected:
            raise ValueError(f"artifact hash mismatch: {path.name}/{filename}")


def build(model_run, run_paths):
    model_run = Path(model_run).resolve()
    run_paths = [Path(p).resolve() for p in run_paths]
    if len(set(map(str, run_paths))) != len(run_paths):
        raise ValueError("duplicate run must not inflate n")
    model = json.loads((model_run / "with_user_id.json").read_text(encoding="utf-8"))
    model_manifest = json.loads((model_run / "manifest.json").read_text(encoding="utf-8"))
    if model_manifest["status"] != "complete":
        raise ValueError("model preparation incomplete")
    verify_artifacts(model_run, model_manifest, "artifacts")
    manifests, all_rows = [], []
    for path in run_paths:
        m = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
        if m["status"] != "complete" or m["config"]["kind"] != "formal-local-v1":
            raise ValueError("only complete predeclared formal runs accepted")
        if m["model_sha256"] != sha256(model_run / "with_user_id.json"):
            raise ValueError("model mismatch")
        if manifests and (m["config_sha256"] != manifests[0]["config_sha256"] or m["sample_keys"] != manifests[0]["sample_keys"]):
            raise ValueError("formal conditions differ; analyze separately")
        verify_artifacts(path, m, "artifact_sha256")
        rows = read_jsonl(path / "attempts.jsonl")
        for temperature, expected in [("steady", m["config"]["sample_count"]), ("warmup", m["config"]["warmup_pairs"])]:
            for mode in ["plaintext", "ckks"]:
                selected = [r for r in rows if r["temperature"] == temperature and r["requested_mode"] == mode]
                if len(selected) != expected * (m["config"]["repeats"] if temperature == "steady" else 1):
                    raise ValueError("missing or duplicate attempts")
                keys = [(r["sample_key"], r["repeat"], r["attempt"]) for r in selected]
                if len(set(keys)) != len(keys):
                    raise ValueError("duplicate attempt keys")
        manifests.append(m)
        all_rows.extend(rows)
    if not manifests:
        raise ValueError("no runs")
    analysis = new_run(ROOT / "results/processed", "analysis")
    figures = ROOT / "results/figures" / analysis.name
    figures.mkdir(parents=True, exist_ok=False)
    plt.rcParams.update({"font.size": 11, "figure.dpi": 120, "axes.spines.top": False, "axes.spines.right": False})
    saved = []
    def save(fig, name):
        for ext in ["png", "svg"]:
            fig.savefig(figures / f"{name}.{ext}", dpi=220, bbox_inches="tight")
        plt.close(fig)
        saved.append(name)

    summary = {"schema_version": 1, "analysis_id": analysis.name, "source_model_run": model_run.name,
               "source_runs": [p.name for p in run_paths], "independent_process_runs": len(manifests),
               "model_sha256": sha256(model_run / "with_user_id.json"), "protocol": manifests[0]["config"]["protocol"],
               "classification_quality": json.loads((model_run / "metrics.json").read_text(encoding="utf-8")),
               "environment": manifests[0]["environment"], "ckks_parameters": manifests[0]["ckks"], "latency_by_run": [],
               "evidence": {p.relative_to(ROOT).as_posix(): sha256(p / "manifest.json") for p in [model_run, *run_paths]}}
    predictions = read_jsonl(model_run / "predictions.jsonl")
    full_test = [p for p in predictions if p["model"] == "with_user_id" and p["split"] == "test"]
    summary["full_test_classification_ci95"] = cluster_classification_ci(full_test)
    steady = [r for r in all_rows if r["temperature"] == "steady"]
    summary["steady_status_counts"] = dict(Counter(r["status"] for r in steady))
    summary["warmup_status_counts"] = dict(Counter(r["status"] for r in all_rows if r["temperature"] == "warmup"))
    summary["fallback_count"] = sum(r["fallback"] for r in all_rows)
    summary["coverage_by_mode_class"] = {}
    for mode in ["plaintext", "ckks"]:
        summary["coverage_by_mode_class"][mode] = {}
        for label in [0, 1]:
            subset = [r for r in steady if r["requested_mode"] == mode and r["label"] == label]
            summary["coverage_by_mode_class"][mode][str(label)] = {"attempted": len(subset), "successful": sum(r["status"] == "success" for r in subset)}
    for m in manifests:
        entry = {"run_key": m["run_key"], "modes": {}, "resources": m["resources"], "initialization_ns": m["initialization_ns"]}
        for mode in ["plaintext", "ckks"]:
            rows = [r for r in steady if r["run_key"] == m["run_key"] and r["requested_mode"] == mode and r["status"] == "success"]
            entry["modes"][mode] = {name: describe([r["timings"][name]["duration_ns"]/1e6 for r in rows if name in r["timings"]])
                                     for name in ["e2e", "preprocessing", "encryption", "inference", "decryption", "result_processing", "serialization_diagnostic"]}
        by_pair = defaultdict(dict)
        for r in steady:
            if r["run_key"] == m["run_key"] and r["status"] == "success":
                by_pair[r["pair_key"]][r["requested_mode"]] = r
        differences = [(v["ckks"]["timings"]["e2e"]["duration_ns"]-v["plaintext"]["timings"]["e2e"]["duration_ns"])/1e6
                       for v in by_pair.values() if set(v) == {"plaintext", "ckks"}]
        entry["paired_e2e_difference_ms"] = describe(differences)
        summary["latency_by_run"].append(entry)
    summary["run_level_paired_mean_difference_ci95_ms"] = mean_ci([r["paired_e2e_difference_ms"]["mean"] for r in summary["latency_by_run"] if r["paired_e2e_difference_ms"]["n"]])
    paired = defaultdict(dict)
    for r in steady:
        if r["status"] == "success":
            paired[(r["run_key"], r["pair_key"])][r["requested_mode"]] = r
    pairs = [p for p in paired.values() if set(p) == {"plaintext", "ckks"} and set(p["ckks"]["encrypted_fields"]) == set(model["features"])]
    canonical = [p for p in pairs if p["plaintext"]["run_key"] == manifests[0]["run_key"]]
    if not canonical:
        raise ValueError("no canonical valid pairs")
    summary["unique_paired_classification_n"] = len(canonical)
    for mode in ["plaintext", "ckks"]:
        summary["paired_"+mode+"_classification"] = metrics([p[mode]["label"] for p in canonical], [p[mode]["score"] for p in canonical])
    errors = [p["ckks"]["score"] - p["plaintext"]["score"] for p in pairs]
    first_errors = [p["ckks"]["score"] - p["plaintext"]["score"] for p in canonical]
    summary["consistency"] = {"score_measurements": len(pairs), "unique_rows": len(canonical),
                              "signed_error": describe(errors), "absolute_error": describe(np.abs(errors)),
                              "rmse": float(np.sqrt(np.mean(np.square(errors)))),
                              "canonical_disagreements": sum(p["ckks"]["prediction"] != p["plaintext"]["prediction"] for p in canonical),
                              "all_run_disagreements": sum(p["ckks"]["prediction"] != p["plaintext"]["prediction"] for p in pairs),
                              "canonical_out_of_range": sum(p["ckks"].get("out_of_range", False) for p in canonical)}
    near = [p for p in canonical if abs(p["plaintext"]["score"]-.5) <= manifests[0]["config"]["delta"]]
    summary["consistency"]["near_threshold"] = {"delta": manifests[0]["config"]["delta"], "n": len(near),
        "disagreements": sum(p["ckks"]["prediction"] != p["plaintext"]["prediction"] for p in near)}
    # Separate polynomial approximation from encryption arithmetic.
    lookup = {r["sample_key"]: r for r in generate(WorkloadConfig(**model["training_config"]["workload"]))}
    numeric_errors, approximation_errors = [], []
    for p in pairs:
        z = float(np.dot(transform(lookup[p["plaintext"]["sample_key"]], model), model["weights"]) + model["bias"])
        cubic = .5 + .197*z - .004*z**3
        numeric_errors.append(p["ckks"]["score"] - cubic)
        approximation_errors.append(cubic - p["plaintext"]["score"])
    summary["consistency"]["ckks_minus_plain_cubic"] = describe(numeric_errors)
    summary["consistency"]["plain_cubic_minus_plain_sigmoid"] = describe(approximation_errors)
    summary["ciphertext_size_bytes"] = describe([p["ckks"]["serialized_bytes"] for p in pairs if p["ckks"]["serialized_bytes"] is not None])

    fig, ax = plt.subplots(figsize=(7.4, 4.5))
    for mode, color in [("plaintext", "#167c80"), ("ckks", "#c25b27")]:
        values = [r["timings"]["e2e"]["duration_ns"]/1e6 for r in steady if r["requested_mode"] == mode and r["status"] == "success"]
        x = np.sort(values)
        ax.step(x, np.arange(1, len(x)+1)/len(x), label=f"{mode}: {len(x)} timings", color=color)
    ax.set(xscale="log", xlabel="End-to-end latency (ms, logarithmic)", ylabel="Empirical cumulative fraction",
           title=f"Local steady latency · {len(manifests)} processes · {len(canonical)} unique rows")
    ax.legend(); ax.grid(alpha=.15); save(fig, "latency-ecdf")

    fig, ax = plt.subplots(figsize=(7.4, 4.5))
    ax.boxplot([[r["timings"]["e2e"]["duration_ns"]/1e6 for r in steady if r["requested_mode"] == mode and r["status"] == "success"] for mode in ["plaintext", "ckks"]], tick_labels=["Plaintext", "CKKS"])
    ax.set(yscale="log", ylabel="End-to-end latency (ms, logarithmic)", title="All retained steady timings · repeated inputs, not independent classification rows")
    save(fig, "latency-boxplot")

    fig, ax = plt.subplots(figsize=(7.4, 4.5))
    colors = ["#375d8a", "#22a398", "#b26430", "#8661a5", "#747d8c"]
    names = ["preprocessing", "encryption", "inference", "decryption", "result_processing"]
    bottoms = np.zeros(len(manifests))
    for name, color in zip(names, colors):
        vals = [r["modes"]["ckks"][name].get("mean", 0) for r in summary["latency_by_run"]]
        ax.bar(range(1, len(manifests)+1), vals, bottom=bottoms, label=name, color=color)
        bottoms += vals
    ax.plot(range(1,len(manifests)+1), [r["modes"]["ckks"]["e2e"]["mean"] for r in summary["latency_by_run"]], "ko", label="independent E2E timer")
    ax.set(xlabel="Independent process run", ylabel="Mean time per row (ms)", title="CKKS stages · serialization diagnostic excluded")
    ax.legend(fontsize=9); save(fig, "ckks-stages")

    fig, axes = plt.subplots(1,2,figsize=(9,4))
    x = np.arange(1,len(manifests)+1)
    axes[0].bar(x,[m["resources"]["sampled_peak_rss_bytes"]/2**20 for m in manifests],color="#146b70")
    axes[0].set(xlabel="Independent process run",ylabel="Observed peak RSS (MiB)",title="10ms sampled, whole-run memory")
    axes[1].bar(x,[m["resources"]["process_cpu_percent_one_core_basis"] for m in manifests],color="#c25b27")
    axes[1].set(xlabel="Independent process run",ylabel="Process CPU (% of one logical core)",title="Whole run incl. setup, diagnostics and IO")
    fig.tight_layout();save(fig,"whole-run-resources")

    fig, axes = plt.subplots(1, 2, figsize=(10, 4.4))
    a = [p["plaintext"]["score"] for p in canonical]; b = [p["ckks"]["score"] for p in canonical]
    axes[0].scatter(a,b,s=20,alpha=.75,color="#167c80"); axes[0].plot([min(a),max(a)],[min(a),max(a)],"k--",linewidth=.8)
    axes[0].set(xlabel="Plain sigmoid score", ylabel="Raw decrypted CKKS cubic score", title=f"Paired scores · n={len(a)} unique rows")
    axes[1].hist(first_errors,bins="auto",color="#c25b27")
    axes[1].set(xlabel="CKKS cubic − plain sigmoid", ylabel="Unique rows", title="Error includes activation approximation")
    fig.tight_layout(); save(fig, "score-consistency")

    fig, axes = plt.subplots(1,2,figsize=(9,4))
    for ax, mode in zip(axes,["plaintext","ckks"]):
        cm = np.asarray(summary["paired_"+mode+"_classification"]["confusion_matrix"])
        ax.imshow(cm,cmap="Blues"); ax.set(xticks=[0,1],yticks=[0,1],xlabel="Predicted",ylabel="Actual",title=f"{mode} · {len(canonical)} paired rows")
        for (i,j),v in np.ndenumerate(cm): ax.text(j,i,str(v),ha="center",va="center")
    fig.tight_layout(); save(fig,"paired-confusion")

    fig, axes = plt.subplots(1,2,figsize=(9,4))
    for name,color in [("with_user_id","#167c80"),("without_user_id","#c25b27")]:
        subset=[r for r in predictions if r["split"]=="test" and r["model"]==name]
        y=[r["label"] for r in subset]; s=[r["score"] for r in subset]
        fpr,tpr,_=roc_curve(y,s); precision,recall,_=precision_recall_curve(y,s)
        axes[0].plot(fpr,tpr,label=name,color=color); axes[1].plot(recall,precision,label=name,color=color)
    axes[0].set(xlabel="False positive rate",ylabel="True positive rate",title=f"ROC · {len(full_test)} held-out synthetic rows")
    axes[1].set(xlabel="Recall",ylabel="Precision",title="Precision–recall · AP reported separately")
    for ax in axes: ax.legend(fontsize=9); ax.grid(alpha=.15)
    fig.tight_layout(); save(fig,"classification-curves")

    summary["figures"] = [f"results/figures/{analysis.name}/{name}.png" for name in saved]
    write_json(analysis / "summary.json", summary)
    write_json(analysis / "analysis-manifest.json", {"source_artifacts": summary["evidence"],
               "analysis_source_sha256": sha256(Path(__file__)), "summary_sha256": sha256(analysis/"summary.json"),
               "figure_sha256": {p.name: sha256(p) for p in figures.iterdir()}})
    dashboard(summary, analysis, figures, saved)
    return analysis


def dashboard(s, analysis, figures, names):
    from datetime import datetime, timezone, timedelta
    dashboard_dir = ROOT / "dashboard"
    dashboard_dir.mkdir(exist_ok=True)
    quality = s["classification_quality"]["with_user_id"]["test"]
    c = s["consistency"]
    def esc(v): return html.escape(str(v))
    cards = "".join(f'<article class="metric"><span>{esc(label)}</span><strong>{esc(value)}</strong><small>{esc(note)}</small></article>' for label,value,note in [
        ("明文分類 F1",f"{quality['f1']:.3f}",f"{quality['n']} 筆合成獨立測試事件"),
        ("明文 Recall",f"{quality['recall']:.1%}","固定 threshold 0.5；不調整不利結果"),
        ("真實 CKKS 配對",str(s['unique_paired_classification_n']),f"{s['independent_process_runs']} 個獨立 process，重複不增加分類 n"),
        ("分類分歧",str(c['canonical_disagreements']),"第一正式 run；其他 run 另存穩定性結果")])
    rows = "".join(f"<tr><td>{i+1}</td><td>{r['modes']['plaintext']['e2e']['median']:.4f}</td><td>{r['modes']['ckks']['e2e']['median']:.2f}</td><td>{r['resources']['sampled_peak_rss_bytes']/2**20:.0f}</td></tr>" for i,r in enumerate(s["latency_by_run"]))
    gallery = "".join(f'<figure><img loading="lazy" src="../results/figures/{analysis.name}/{name}.png" alt="{esc(name)}"><figcaption>{esc(name)} · <a href="../results/figures/{analysis.name}/{name}.svg">SVG</a></figcaption></figure>' for name in names)
    body = f'''<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>IDS_APPAD · Research Evidence</title><style>
:root{{color-scheme:light;--ink:#183047;--teal:#146b70}}*{{box-sizing:border-box}}body{{margin:0;background:#f4f7fa;color:var(--ink);font:16px/1.65 system-ui,"Microsoft JhengHei",sans-serif}}main{{max-width:1180px;margin:auto;padding:40px 24px}}a{{color:var(--teal)}}header{{border-bottom:3px solid var(--teal);padding-bottom:24px}}.eyebrow{{font-size:.9rem;letter-spacing:.12em;color:var(--teal)}}h1{{font-size:clamp(2rem,4vw,3.2rem);margin:.3em 0}}h2{{font-size:1.4rem;margin:1.7em 0 .6em}}.muted,small{{color:#506477}}.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin:28px 0}}article.metric{{display:flex;flex-direction:column;padding:20px;background:white;border:1px solid #d7e1e8;border-radius:8px}}strong{{font-size:2rem;line-height:1.4}}small{{font-size:.88rem}}.notice{{border-left:4px solid #b35d28;background:#fff2e8;padding:18px 22px}}table{{width:100%;border-collapse:collapse;background:white}}td,th{{padding:12px;text-align:left;border-bottom:1px solid #d7e1e8}}.gallery{{display:grid;grid-template-columns:1fr 1fr;gap:20px}}figure{{background:white;margin:0;padding:12px;border:1px solid #d7e1e8;border-radius:8px}}img{{display:block;width:100%;height:auto}}figcaption{{font-size:.9rem;padding:8px}}details{{background:white;margin:16px 0;padding:16px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;font-size:.88rem}}nav{{display:flex;gap:20px;flex-wrap:wrap}}@media(max-width:800px){{.cards,.gallery{{grid-template-columns:1fr 1fr}}}}@media(max-width:520px){{.cards,.gallery{{grid-template-columns:1fr}}main{{padding:24px 14px}}td,th{{padding:8px;font-size:.88rem}}}}
</style><main><header><div class="eyebrow">IDS_APPAD / RESEARCH EVIDENCE</div><h1>從可執行系統，到可查核證據</h1><p>本機明文與同態加密對照、使用者隔離測試、逐次數據與方法版本。</p><nav><a href="#results">實驗結果</a><a href="#figures">研究圖表</a><a href="#method">方法與限制</a><a href="../docs/research/reproducibility.md">重現 SOP</a></nav><p class="muted">更新 {datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M +08:00')} · {esc(s['protocol'])} · Git {esc(s['environment']['git_sha'][:8])}，另含 manifest 的工作樹來源雜湊</p></header>
<div class="notice"><b>受控合成資料研究</b>：資料是應用層登入 session，不是真實封包或企業流量。此處結果不能證明真實部署的偵測能力。完整 CKKS 使用密文 cubic sigmoid；與明文 sigmoid 的分數差同時包含激活函數近似與 CKKS 數值誤差。</div>
<div class="cards">{cards}</div><section id="results"><h2>獨立程序重複量測</h2><p>每 run {s['unique_paired_classification_n']} 個配對，兩組暖機另存。所有成功慢樣本保留；無實際網路傳輸。下表為穩態 E2E 中位數，記憶體為整個 run 的 10ms 抽樣峰值。</p><table><thead><tr><th>Run</th><th>明文 (ms)</th><th>CKKS (ms)</th><th>程序 RSS (MiB)</th></tr></thead><tbody>{rows}</tbody></table><p>穩態狀態：{esc(s['steady_status_counts'])}；fallback {s['fallback_count']}。CKKS − 明文 RMSE {c['rmse']:.6g}，最大 absolute error {c['absolute_error']['max']:.6g}。閾值附近 n={c['near_threshold']['n']}，分歧 {c['near_threshold']['disagreements']}。</p><p><a href="../results/processed/{analysis.name}/summary.json">完整統計 JSON</a> · <a href="../results/processed/{analysis.name}/analysis-manifest.json">來源與圖表雜湊</a> · <a href="../PROGRESS.md">研究進度</a></p></section>
<section id="figures"><h2>由原始數據自動產生的圖表</h2><div class="gallery">{gallery}</div></section>
<section id="method"><h2>方法、進度與已知限制</h2><p>A0/A1 已沿用；A2 工具、合成 pilot、本機正式對照、可控制重播與同條件初始化優化已建立。HTTP另有雙client的loopback正確性證據，完整進度與阻塞見PROGRESS.md。</p><ul><li>595 個合成 test sessions／30 位未見使用者，scaler 僅 fit train。User ID ablation 共用切分。</li><li>CKKS 參數 degree16384、[60,40,40,40,40,60]、scale2^40，scalar packing、threads1；失敗不回退明文。</li><li><b>{c['canonical_out_of_range']}/{s['unique_paired_classification_n']}個原始CKKS cubic分數超出[0,1]，不能當有效機率。</b>分類一致不代表分數一致或機率校準。相對同明文cubic的數值差另列完整JSON。</li><li>序列化是 E2E 外獨立診斷；context 與金鑰初始化不混入穩態。local context 由 client 持有，公開 context 的計算能力另由回歸測試驗證。</li><li>5 個短時段 process 無法涵蓋跨日／跨硬體變異；不把480次重複分數當480個獨立分類樣本。</li><li>既有資料來源／授權 UNKNOWN；舊 benchmark 不是 CKKS 證據。HTTP已修正公開context路由，仍缺TLS與身份認證，限本機研究。</li><li>官方本機自動化每五小時觸發，需電腦與 desktop app 執行；到期與錯過排程行為尚未實測。</li></ul><p><a href="../docs/research/experiment-protocol.md">方法版本</a> · <a href="../docs/research/research-limitations.md">完整限制</a> · <a href="../docs/research/system-workflow.md">系統工作流</a></p></section>
<details><summary>Run IDs 與加密參數</summary><pre>{esc(json.dumps({'model_run':s['source_model_run'],'runs':s['source_runs'],'ckks':s['ckks_parameters']},ensure_ascii=False,indent=2))}</pre></details><footer class="muted">原團隊系統與後續改善分開歸屬。此頁可離線開啟，無外部腳本、分析追蹤或資料上傳。</footer></main></html>'''
    body = body.replace("到期與錯過排程行為尚未實測", "已觀察首輪自動觸發因研究鎖跳過；關機／錯過排程策略未驗證")
    body = body.replace("此處結果不能證明真實部署的偵測能力。", f"此處結果不能證明真實部署的偵測能力。<b>{c['canonical_out_of_range']}/{s['unique_paired_classification_n']} 個原始 cubic 分數超出 [0,1]，不能當作有效機率。</b>")
    (dashboard_dir / "index.html").write_text(body, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-run", required=True)
    parser.add_argument("--runs", nargs="+", required=True)
    args = parser.parse_args()
    print(build(args.model_run, args.runs))
