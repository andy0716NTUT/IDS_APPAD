"""Rebuild exploratory count/coverage/sensitivity summaries without pooling conditions."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

from experiments.analyze import describe, read_jsonl, verify_artifacts
from experiments.common import ROOT, new_run, sha256, write_json
import matplotlib.pyplot as plt
import numpy as np


def build(path):
    path=Path(path)
    matrix=json.loads((path/"manifest.json").read_text(encoding="utf-8"))
    if matrix["status"]!="complete" or len(matrix["children"])!=9:raise ValueError("incomplete matrix")
    summary={"matrix_source":path.name,"matrix_manifest_sha256":sha256(path/"manifest.json"),
             "note":"one independent process per condition, exploratory, no CI; privacy coverage differs",
             "metadata_erratum":"Initial matrix child manifests inherited the static full-encryption scenario label; actual_path, encrypted_fields and encryption_contract correctly mark 1/2-field partial coverage. Analyses use actual fields. Raw records retained unchanged; label fixed for future runs.",
             "field_count":[],"sensitivity":[]}
    for child in matrix["children"]:
        run=ROOT/"results/raw"/child["run_key"]
        if sha256(run/"manifest.json")!=child["manifest_sha256"]:raise ValueError("changed child manifest")
        m=json.loads((run/"manifest.json").read_text(encoding="utf-8"))
        if m["status"]!="complete" or m["model_sha256"]!=matrix["model_sha256"]:raise ValueError("invalid condition")
        verify_artifacts(run,m,"artifact_sha256")
        rows=[r for r in read_jsonl(run/"attempts.jsonl") if r["temperature"]=="steady"]
        if child["module"]=="experiments.benchmark":
            c=m["config"];he=[r for r in rows if r["requested_mode"]=="ckks"]
            good=[r for r in he if r["status"]=="success"]
            if any(len(r["encrypted_fields"])!=c["encrypted_field_count"] for r in good):raise ValueError("coverage mismatch")
            elapsed=(max(r["timings"]["e2e"]["end_ns"] for r in rows)-min(r["timings"]["e2e"]["start_ns"] for r in rows))/1e9
            summary["field_count"].append({"run":run.name,"rows":c["sample_count"],"encrypted_fields":c["encrypted_field_count"],
                "attempted":len(he),"successful":len(good),"fallback":sum(r["fallback"] for r in rows),
                "ciphertext_bytes":describe([r["serialized_bytes"] for r in good]),
                "ckks_e2e_ms":describe([r["timings"]["e2e"]["duration_ns"]/1e6 for r in good]),
                "ckks_inference_ms":describe([r["timings"]["inference"]["duration_ns"]/1e6 for r in good]),
                "observed_pair_stream_rows_per_second":len(good)/elapsed,
                "stream_scope":"plaintext+CKKS pair stream including diagnostic serialization and raw IO between first/last E2E",
                "sampled_peak_rss_bytes":m["resources"]["sampled_peak_rss_bytes"]})
        else:
            t=m["traffic_manifests"][0]
            summary["sensitivity"].append({"run":run.name,"ratio":m["config"]["sensitive_ratio"],
                "attempted":len(rows),"actual_sensitive_count":sum(r["sensitive"] for r in rows),
                "features_seed":m["config"]["seed"],"realized":t["realized"],
                "service_ms":describe([r["timings"]["service"]["duration_ns"]/1e6 for r in rows if r["status"]=="success"]),
                "response_ms":describe([r["response_ns"]/1e6 for r in rows])})
    output=new_run(ROOT/"results/processed","matrix-analysis")
    figs=ROOT/"results/figures"/output.name;figs.mkdir()
    saved=[]
    def save(fig,name):
        for ext in ["png","svg"]:fig.savefig(figs/f"{name}.{ext}",dpi=220,bbox_inches="tight")
        plt.close(fig);saved.append(name)
    fig,axes=plt.subplots(1,2,figsize=(10,4.3))
    for count,color in [(8,"#146b70"),(32,"#c25b27")]:
        a=sorted([r for r in summary["field_count"] if r["rows"]==count],key=lambda r:r["encrypted_fields"])
        axes[0].plot([r["encrypted_fields"] for r in a],[r["ciphertext_bytes"]["mean"]/2**20 for r in a],"o-",label=f"{count} rows",color=color)
        axes[1].plot([r["encrypted_fields"] for r in a],[r["ckks_e2e_ms"]["median"] for r in a],"o-",label=f"{count} rows",color=color)
    axes[0].set(xlabel="Actually encrypted model features",ylabel="Input ciphertext size (MiB; auxiliary zero excluded)",title="Scalar packing · same security parameters")
    axes[1].set(xlabel="Actually encrypted model features",ylabel="Median CKKS service E2E (ms)",title="1/2 fields are partial-privacy cost ablations")
    for ax in axes:ax.set_xticks([1,2,4]);ax.legend();ax.grid(alpha=.15)
    fig.tight_layout();save(fig,"field-count-cost")
    fig,axes=plt.subplots(1,2,figsize=(10,4.3))
    for fields,color in [(1,"#6f809b"),(2,"#146b70"),(4,"#c25b27")]:
        a=sorted([r for r in summary["field_count"] if r["encrypted_fields"]==fields],key=lambda r:r["rows"])
        axes[0].plot([r["rows"] for r in a],[r["observed_pair_stream_rows_per_second"] for r in a],"o-",label=f"{fields} encrypted features",color=color)
    axes[0].set(xlabel="Rows per paired workload",ylabel="Observed pair-stream rows/s",title="Includes diagnostic serialization and raw IO")
    axes[0].legend(fontsize=9)
    a=sorted(summary["sensitivity"],key=lambda r:r["ratio"])
    x=np.arange(len(a))
    axes[1].bar(x,[r["realized"]["dispatch_rate_per_second"] for r in a],color="#146b70")
    axes[1].axhline(20,color="#c25b27",linestyle="--",label="target20/s")
    axes[1].set_xticks(x,[f"{r['ratio']:.0%}" for r in a]);axes[1].set(xlabel="Full-CKKS sensitive session ratio",ylabel="Actual dispatch rate (events/s)",title="40 identical-feature sessions per ratio")
    axes[1].legend(fontsize=9);fig.tight_layout();save(fig,"count-and-sensitive-load")
    summary["figures"]=[f"results/figures/{output.name}/{n}.png" for n in saved]
    write_json(output/"summary.json",summary)
    write_json(output/"analysis-manifest.json",{"matrix_manifest_sha256":summary["matrix_manifest_sha256"],"source_sha256":sha256(Path(__file__)),"summary_sha256":sha256(output/"summary.json"),"figure_sha256":{p.name:sha256(p) for p in figs.iterdir()}})
    page=ROOT/"dashboard/index.html";body=page.read_text(encoding="utf-8")
    gallery="".join(f'<figure><img src="../results/figures/{output.name}/{n}.png" alt="{n}"><figcaption>{n} · <a href="../results/figures/{output.name}/{n}.svg">SVG</a></figcaption></figure>' for n in saved)
    section=f'<section id="matrix"><h2>欄位、筆數與敏感比例的受控擴展</h2><p>8／32筆 × 1／2／4個加密欄位，以及40筆 × 0／50／100%敏感session，9個獨立條件。每條件1run，僅作描述，無CI。1／2欄位的隱私覆蓋較少，禁止解讀為相同隱私要求下的加速；安全參數均相同。</p><div class="gallery">{gallery}</div><p><a href="../results/processed/{output.name}/summary.json">矩陣完整原始來源與統計</a> · <a href="../docs/research/matrix-protocol.md">凍結的矩陣方法</a></p></section>'
    body=body.replace('<footer',section+'<footer',1);page.write_text(body,encoding="utf-8")
    return output


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--matrix",required=True)
    a=p.parse_args();print(build(a.matrix))
