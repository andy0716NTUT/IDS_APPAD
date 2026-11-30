"""Generate manifests and replay synthetic sessions locally with actual arrival timing."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from time import perf_counter_ns, sleep

import numpy as np

from experiments.benchmark import ResourceSampler
from experiments.common import ROOT, append_jsonl, environment, new_run, sha256, stage, write_json
from experiments.model import plain_score, transform
from experiments.workload import WorkloadConfig, generate, manifest


def replay(model_path, config_path):
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not 1 <= config["count"] <= 200:
        raise ValueError("pilot-scale replay requires 1..200 events per scenario")
    model = json.loads(Path(model_path).read_text(encoding="utf-8"))
    run = new_run(ROOT / "results/raw", "traffic")
    info = {"schema_version": 1, "status": "running", "environment": environment(), "config": config,
            "config_sha256": sha256(config_path), "model_sha256": sha256(model_path),
            "command": ["python", "-m", "experiments.traffic", "--model", str(model_path), "--config", str(config_path)],
            "scenario_order": [], "traffic_manifests": [], "protocol": "traffic-v1", "fallback_policy": "disabled",
            "privacy_policy": "sensitive sessions encrypt all four features; other sessions plain",
            "initialization_ns": {}}
    write_json(run / "manifest.json", info)
    from ckks_homomorphic_encryption import CKKSEncryptor
    from logistic_regression_model.inference.logistic_regression_ckks import LogisticRegressionCKKS
    try:
        with ResourceSampler() as resources:
            with stage(info["initialization_ns"], "ckks_constructor"):
                encryptor = CKKSEncryptor(n_threads=1)
            ckks = LogisticRegressionCKKS(encryptor, dict(zip(model["features"], model["weights"])), model["bias"])
            info["ckks"] = encryptor.parameters
            warm = generate(WorkloadConfig(count=max(3, config["warmup_pairs"]), users=config["users"], seed=48))
            with (run / "attempts.jsonl").open("x", encoding="utf-8") as stream:
                for index, r in enumerate(warm[:config["warmup_pairs"]]):
                    x = dict(zip(model["features"], transform(r, model)))
                    start = perf_counter_ns()
                    result = encryptor.decrypt(ckks.evaluate_encrypted(ckks.encrypt_input(x, set(model["features"]))))
                    append_jsonl(stream, {"temperature": "warmup", "index": index, "duration_ns": perf_counter_ns()-start, "score": result})
                for scenario in config["scenarios"]:
                    for rate in config["rates"]:
                        cfg = WorkloadConfig(**{k: config[k] for k in ["count", "users", "seed", "anomaly_ratio", "sensitive_ratio"]}, scenario=scenario, rate=rate)
                        events = generate(cfg)
                        traffic = manifest(cfg, events)
                        key = f"{scenario}/{rate}"
                        info["scenario_order"].append(key)
                        info["traffic_manifests"].append(traffic)
                        write_json(run / "manifest.json", info)
                        start = perf_counter_ns()
                        dispatches, completions, failures, lateness = [], [], 0, []
                        for event in events:
                            target = start + event["arrival_ns"]
                            remaining = (target - perf_counter_ns())/1e9
                            if remaining > 0:
                                sleep(remaining)
                            dispatched = perf_counter_ns()
                            row = {"temperature": "steady", "scenario_key": key, "sample_key": event["sample_key"],
                                   "label": event["label"], "sensitive": event["sensitive"], "target_ns": target,
                                   "dispatch_ns": dispatched, "lateness_ns": max(0, dispatched-target),
                                   "mode": "ckks" if event["sensitive"] else "plaintext", "status": "success",
                                   "fallback": False, "score": None, "prediction": None, "timings": {}}
                            try:
                                with stage(row["timings"], "service"):
                                    v = transform(event, model)
                                    if event["sensitive"]:
                                        x = dict(zip(model["features"], v))
                                        score = float(encryptor.decrypt(ckks.evaluate_encrypted(ckks.encrypt_input(x, set(model["features"])))))
                                    else:
                                        score = plain_score(v, model)
                                    if not np.isfinite(score):
                                        raise ValueError("nonfinite")
                                    row.update(score=score, prediction=int(score>=.5))
                            except Exception as exc:
                                row.update(status="failure", reason_code=type(exc).__name__)
                                failures += 1
                            completed = perf_counter_ns()
                            row.update(completed_ns=completed, response_ns=completed-target)
                            dispatches.append(dispatched); completions.append(completed); lateness.append(row["lateness_ns"])
                            append_jsonl(stream, row)
                        wall = (completions[-1]-start)/1e9
                        traffic["realized"] = {"attempts": len(events), "failures": failures,
                            "successful_completion_rate_per_second": (len(events)-failures)/wall,
                            "dispatch_rate_per_second": (len(events)-1)/((dispatches[-1]-dispatches[0])/1e9) if len(events)>1 else None,
                            "mean_lateness_ms": float(np.mean(lateness)/1e6), "max_lateness_ms": max(lateness)/1e6,
                            "observed_seconds": wall, "timing_note": "response includes scheduling backlog; service excludes waiting; raw writer may delay later dispatches"}
                        write_json(run / "manifest.json", info)
        info["resources"] = {"sampled_peak_rss_bytes": max(r["rss_bytes"] for r in resources.samples), "rss_sampling_interval_seconds": .01,
                             "cpu_seconds": resources.cpu_seconds, "whole_run_wall_seconds": resources.wall_seconds}
        write_json(run / "resource_samples.json", resources.samples)
        info["status"] = "complete"
    except Exception as exc:
        info.update(status="failed", reason_code=type(exc).__name__)
        write_json(run / "manifest.json", info)
        raise
    info["artifact_sha256"] = {p.name: sha256(p) for p in run.iterdir() if p.name != "manifest.json"}
    write_json(run / "manifest.json", info)
    return run


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--config", default="experiments/configs/traffic-v1.json")
    args = parser.parse_args()
    print(replay(args.model, args.config))
