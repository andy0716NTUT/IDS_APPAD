"""Independent process comparison for LRModelServer plaintext initialization."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter_ns

from experiments.common import ROOT, append_jsonl, environment, new_run, sha256, write_json

WEIGHTS = {"user_id": -.1, "session_duration": .3, "failed_attempts": .7, "behavioral_score": -.8}
EVENT = {"user_id": .5, "session_duration": .5, "failed_attempts": .5, "behavioral_score": .5}


def worker():
    import psutil
    from server_module.server import LRModelServer
    before = psutil.Process().memory_info().rss
    start = perf_counter_ns()
    server = LRModelServer.from_weights(WEIGHTS, bias=.1)
    initialized = perf_counter_ns()
    score = server.predict_proba_plain(EVENT)
    end = perf_counter_ns()
    return {"constructor_ns": initialized-start, "first_plain_inference_ns": end-initialized,
            "constructor_to_first_plain_ns": end-start, "score": score,
            "rss_before_bytes": before, "rss_after_bytes": psutil.Process().memory_info().rss,
            "ckks_constructed": server.__dict__.get("ckks_model") is not None or server.__dict__.get("_ckks_model") is not None}


def probe(label, count):
    if count != 5:
        raise ValueError("predeclared comparison uses exactly five independent processes")
    run = new_run(ROOT / "results/raw", "init-"+label)
    info = {"status": "running", "protocol": "initialization-ab-v1", "label": label,
            "environment": environment(), "server_source_sha256": sha256(ROOT/"server_module/server.py"),
            "weights": WEIGHTS, "event": EVENT, "bias": .1, "independent_process_runs": count,
            "timer": "perf_counter_ns", "scope": "after imports; from_weights construction to first plain result",
            "command": ["python", "-m", "experiments.initialization_probe", "--label", label]}
    write_json(run / "manifest.json", info)
    with (run/"attempts.jsonl").open("x", encoding="utf-8") as stream:
        for index in range(count):
            result = subprocess.run([sys.executable, "-m", "experiments.initialization_probe", "--worker"], cwd=ROOT, capture_output=True, text=True, check=True)
            row = json.loads(result.stdout)
            append_jsonl(stream, {"index": index, **row})
            info["completed_processes"] = index+1
            write_json(run/"manifest.json", info)
    info.update(status="complete", attempts_sha256=sha256(run/"attempts.jsonl"))
    write_json(run/"manifest.json", info)
    return run


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--label", choices=["before", "after"], default="before")
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    print(json.dumps(worker()) if args.worker else probe(args.label, args.runs))
