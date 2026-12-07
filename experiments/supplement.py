"""Analyze traffic replay and a predeclared plaintext initialization comparison."""
from __future__ import annotations

import argparse
import html
import json
from pathlib import Path

from experiments.analyze import describe, mean_ci, read_jsonl, verify_artifacts
from experiments.common import ROOT, new_run, sha256, write_json
import matplotlib.pyplot as plt
import numpy as np


def build(traffic_path, before_path, after_path):
    traffic_path, before_path, after_path = map(Path, [traffic_path, before_path, after_path])
    traffic = json.loads((traffic_path/"manifest.json").read_text(encoding="utf-8"))
    if traffic["status"] != "complete": raise ValueError("traffic incomplete")
    verify_artifacts(traffic_path, traffic, "artifact_sha256")
    rows = [r for r in read_jsonl(traffic_path/"attempts.jsonl") if r["temperature"] == "steady"]
    run = new_run(ROOT/"results/processed", "supplement")
    figures = ROOT/"results/figures"/run.name
    figures.mkdir()
    summary = {"traffic_source": traffic_path.name, "traffic_manifests": traffic["traffic_manifests"],
               "traffic_resources": traffic["resources"], "traffic_status_counts": {}, "initialization": {},
               "source_manifest_sha256": {p.name: sha256(p/"manifest.json") for p in [traffic_path, before_path, after_path]}}
    from collections import Counter
    summary["traffic_status_counts"] = dict(Counter(r["status"] for r in rows))
    saved = []
    def save(fig, name):
        for ext in ["png","svg"]:fig.savefig(figures/f"{name}.{ext}",dpi=220,bbox_inches="tight")
        plt.close(fig); saved.append(name)
    fig, axes = plt.subplots(1,2,figsize=(12,4.8))
    labels, scheduled, dispatch, lateness = [], [], [], []
    for item in traffic["traffic_manifests"]:
        labels.append(f"{item['config']['scenario']}\n{item['config']['rate']:g}/s target")
        scheduled.append(item["scheduled_rate_per_second"])
        dispatch.append(item["realized"]["dispatch_rate_per_second"])
        lateness.append(item["realized"]["mean_lateness_ms"])
    x=np.arange(len(labels))
    axes[0].bar(x-.18, scheduled,.36,label="finite scheduled rate",color="#91bcbc")
    axes[0].bar(x+.18, dispatch,.36,label="actual dispatch rate",color="#146b70")
    axes[0].set(ylabel="Events per second",title="Local replay · 40 sessions per condition · 50% full CKKS")
    axes[0].legend(fontsize=9)
    axes[1].bar(x,lateness,color="#c25b27")
    axes[1].set(ylabel="Mean dispatch lateness (ms)",title="Single consumer backlog · no concurrent request claim")
    for ax in axes:ax.set_xticks(x,labels,rotation=55,ha="right",fontsize=9)
    fig.tight_layout(); save(fig,"traffic-rates-and-backlog")
    fig, ax=plt.subplots(figsize=(8,4.8))
    for rate,color in [(5.0,"#146b70"),(40.0,"#c25b27")]:
        a=np.sort([r["response_ns"]/1e6 for r in rows if r["scenario_key"].endswith("/"+str(rate))])
        ax.step(a,np.arange(1,len(a)+1)/len(a),label=f"target {rate:g}/s · {len(a)} events pooled across scenarios",color=color)
    ax.set(xlabel="Scheduled arrival to completion (ms)",ylabel="Empirical cumulative fraction",title="Replay response includes backlog, service and writer delays")
    ax.legend(fontsize=9);save(fig,"traffic-response-ecdf")
    attempts={}
    for label,path in [("before",before_path),("after",after_path)]:
        m=json.loads((path/"manifest.json").read_text(encoding="utf-8"))
        if m["status"]!="complete" or sha256(path/"attempts.jsonl")!=m["attempts_sha256"]:raise ValueError("invalid initialization evidence")
        a=read_jsonl(path/"attempts.jsonl");attempts[label]=a
        summary["initialization"][label]={"source_run":path.name,"server_source_sha256":m["server_source_sha256"],
            "constructor_ms":describe([r["constructor_ns"]/1e6 for r in a]),
            "constructor_to_first_plain_ms":describe([r["constructor_to_first_plain_ns"]/1e6 for r in a]),
            "mean_ci95_ms":mean_ci([r["constructor_to_first_plain_ns"]/1e6 for r in a]),
            "rss_delta_bytes":describe([r["rss_after_bytes"]-r["rss_before_bytes"] for r in a]),
            "all_ckks_constructed":all(r["ckks_constructed"] for r in a)}
    scores=[r["score"] for a in attempts.values() for r in a]
    if max(scores)-min(scores)>1e-12:raise ValueError("optimization changed plain score")
    summary["initialization"]["scores_identical"]=True
    fig,ax=plt.subplots(figsize=(7,4.5))
    ax.boxplot([[r["constructor_to_first_plain_ns"]/1e6 for r in attempts[label]] for label in ["before","after"]],tick_labels=["Eager CKKS context","Lazy CKKS context"])
    ax.set(yscale="log",ylabel="Constructor to first plaintext result (ms, logarithmic)",title="Plaintext initialization only · 5 independent processes per version")
    save(fig,"plaintext-initialization-before-after")
    summary["figures"]=[f"results/figures/{run.name}/{name}.png" for name in saved]
    write_json(run/"summary.json",summary)
    write_json(run/"analysis-manifest.json",{"source_manifest_sha256":summary["source_manifest_sha256"],"analysis_source_sha256":sha256(Path(__file__)),"summary_sha256":sha256(run/"summary.json"),"figure_sha256":{p.name:sha256(p) for p in figures.iterdir()}})
    page=ROOT/"dashboard/index.html"
    body=page.read_text(encoding="utf-8")
    init=summary["initialization"]
    gallery="".join(f'<figure><img src="../results/figures/{run.name}/{n}.png" alt="{html.escape(n)}"><figcaption>{n} · <a href="../results/figures/{run.name}/{n}.svg">SVG</a></figcaption></figure>' for n in saved)
    section=f'''<section id="traffic"><h2>到達情境與有證據的初始化改善</h2><p>4種場景 × 2種到達率，共320個本機合成事件，{summary['traffic_status_counts']}。單一消費者在高負載下會積壓，response包含等待與服務；同步原始紀錄寫出亦可能延遲下一事件，不將此數字當純推論容量。</p><p>將明文不需要的CKKS初始化延至第一次密文請求：相同合成事件、權重與環境，constructor至第一個明文結果中位數從 {init['before']['constructor_to_first_plain_ms']['median']:.2f} ms 到 {init['after']['constructor_to_first_plain_ms']['median']:.4f} ms，分數相同。此結果只支持明文啟動路徑；首次CKKS仍需原context成本，未宣稱密文穩態加速。</p><div class="gallery">{gallery}</div><p><a href="../results/processed/{run.name}/summary.json">流量與優化完整統計</a> · <a href="../docs/research/optimization-protocol.md">事先定義的優化對照</a></p></section>'''
    if '<section id="traffic">' in body:body=body[:body.index('<section id="traffic">')]+body[body.index('<footer'):]
    body=body.replace('<footer',section+'<footer',1)
    page.write_text(body,encoding="utf-8")
    return run


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--traffic",required=True);parser.add_argument("--before",required=True);parser.add_argument("--after",required=True)
    args=parser.parse_args();print(build(args.traffic,args.before,args.after))
