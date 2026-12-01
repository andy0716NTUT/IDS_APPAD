"""Verify a frozen evidence index, artifact hashes, JSONL and offline links."""
from __future__ import annotations
import argparse
from html.parser import HTMLParser
import json
import math
from pathlib import Path
from urllib.parse import unquote,urlsplit

from experiments.common import ROOT,new_run,sha256,write_json


class Links(HTMLParser):
    def __init__(self):super().__init__();self.paths=[]
    def handle_starttag(self,tag,attrs):
        for key,value in attrs:
            if key in {"href","src"} and value:self.paths.append(value)


def verify(index_path):
    index_path=Path(index_path)
    index=json.loads(index_path.read_text(encoding="utf-8"))
    checked=set();rows=0
    def check(path,expected):
        if sha256(path)!=expected:raise ValueError(f"hash mismatch: {path}")
        checked.add(str(path))
    for name,expected in index["raw_run_manifest_sha256"].items():
        path=ROOT/"results/raw"/name
        check(path/"manifest.json",expected)
        m=json.loads((path/"manifest.json").read_text(encoding="utf-8"))
        if m["status"]!="complete":raise ValueError("incomplete source run")
        for field in ["artifact_sha256","artifacts"]:
            for filename,digest in m.get(field,{}).items():check(path/filename,digest)
        if "attempts_sha256" in m:check(path/"attempts.jsonl",m["attempts_sha256"])
        for raw in path.glob("*.jsonl"):
            for line in raw.read_text(encoding="utf-8").splitlines():
                r=json.loads(line);rows+=1
                if r.get("score") is not None and not math.isfinite(r["score"]):raise ValueError("nonfinite raw score")
                for value in r.get("timings",{}).values():
                    if value["duration_ns"]!=value["end_ns"]-value["start_ns"] or value["duration_ns"]<0:
                        raise ValueError("invalid timer boundary")
    for name,digest in index["analysis_summary_sha256"].items():
        path=ROOT/"results/processed"/name
        check(path/"summary.json",digest)
        m=json.loads((path/"analysis-manifest.json").read_text(encoding="utf-8"))
        check(path/"summary.json",m["summary_sha256"])
        for filename,digest in m["figure_sha256"].items():check(ROOT/"results/figures"/name/filename,digest)
    if "schedule_verification" in index:
        s=index["schedule_verification"];path=ROOT/s["path"]
        check(path/"verification.json",s["verification_sha256"])
        check(path/"automation-memory.md",s["automation_memory_sha256"])
    page=ROOT/"dashboard/index.html";parser=Links();parser.feed(page.read_text(encoding="utf-8"))
    assets=[]
    for link in parser.paths:
        split=urlsplit(link)
        if split.scheme or not split.path:continue
        path=(page.parent/unquote(split.path)).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file():raise ValueError(f"broken/off-repo dashboard link: {link}")
        assets.append(path.relative_to(ROOT).as_posix())
    output=new_run(ROOT/"results/processed","verification")
    write_json(output/"verification.json",{"status":"PASS","evidence_index":index_path.as_posix(),
        "evidence_index_sha256":sha256(index_path),"hash_checked_files":len(checked),"jsonl_rows_checked":rows,
        "local_dashboard_links_checked":len(assets),"dashboard_sha256":sha256(page),
        "verifier_source_sha256":sha256(Path(__file__)),"limits":"Static integrity check; browser layout and real HE are validated separately."})
    return output


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--index",required=True)
    a=p.parse_args();print(verify(a.index))
