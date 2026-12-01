"""Paired local plaintext / strict CKKS benchmark. No network or fallback.

Usage: python -m experiments.benchmark --model results/raw/model-.../with_user_id.json
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import random
import threading
from time import perf_counter_ns

import numpy as np
import psutil

from experiments.common import ROOT, append_jsonl, environment, new_run, sha256, stage, write_json
from experiments.model import plain_score, transform
from experiments.workload import WorkloadConfig, generate


class ResourceSampler:
    """Sample process RSS in memory; no file IO in timed regions."""
    def __init__(self, interval=.01):
        self.interval, self.samples = interval, []
        self.stop = threading.Event()
        self.process = psutil.Process()
        self.worker = threading.Thread(target=self._sample, daemon=True)

    def _sample(self):
        while not self.stop.is_set():
            self.samples.append({"timestamp_ns": perf_counter_ns(), "rss_bytes": self.process.memory_info().rss})
            self.stop.wait(self.interval)

    def __enter__(self):
        self.cpu_start = sum(self.process.cpu_times()[:2])
        self.wall_start = perf_counter_ns()
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.worker.join()
        self.cpu_seconds = sum(self.process.cpu_times()[:2]) - self.cpu_start
        self.wall_seconds = (perf_counter_ns() - self.wall_start)/1e9


def validate_config(config):
    if config["sample_count"] < 1 or config["repeats"] < 1 or config["warmup_pairs"] < 0:
        raise ValueError("invalid trial counts")
    if set(config["modes"]) != {"plaintext", "ckks"} or len(config["modes"]) != 2:
        raise ValueError("paired plaintext and ckks required")
    if not isinstance(config.get("encrypted_field_count",4),int) or not 1 <= config.get("encrypted_field_count",4) <= 4:
        raise ValueError("encrypted_field_count must be an integer in 1..4")


def run_benchmark(model_path, config_path, output=ROOT / "results/raw"):
    model_path = Path(model_path).resolve()
    config_path = Path(config_path).resolve()
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    validate_config(config)
    run = new_run(output, config["kind"])
    info = {"schema_version": 1, "run_key": run.name, "status": "running", "config": config,
            "command": ["python", "-m", "experiments.benchmark", "--model", str(Path(model_path).relative_to(ROOT)),
                        "--config", str(config_path.relative_to(ROOT))],
            "config_sha256": sha256(config_path), "model_sha256": sha256(model_path), "environment": environment(),
            "scenario": "local_four_feature_full_encryption" if config.get("encrypted_field_count",4)==4 else "local_partial_feature_encryption", "timer": "perf_counter_ns",
            "fallback_policy": "disabled_fail_closed", "threshold": .5,
            "serialization_in_e2e": False, "network": None,
            "statistical_unit": "unique held-out row for classification; independent process run for latency CI"}
    write_json(run / "manifest.json", info)
    initialization = {}
    try:
        with stage(initialization, "model_load"):
            model = json.loads(Path(model_path).read_text(encoding="utf-8"))
        if len(model["features"]) != 4:
            raise ValueError("main benchmark requires all four model features")
        encrypted_features = model["features"][:config.get("encrypted_field_count",4)]
        info["encryption_contract"] = {"fields": encrypted_features, "all_model_inputs_encrypted": len(encrypted_features)==4,
                                       "note": "partial-feature cost ablations are not the full-privacy main condition"}
        records = generate(WorkloadConfig(**model["training_config"]["workload"]))
        members = set(model["test_sample_keys"])
        records = [r for r in records if r["sample_key"] in members]
        rng = random.Random(config["seed"])
        rng.shuffle(records)
        if len(records) < config["sample_count"] + config["warmup_pairs"]:
            raise ValueError("insufficient unique test rows")
        warm = records[:config["warmup_pairs"]]
        measured = records[config["warmup_pairs"]:config["warmup_pairs"]+config["sample_count"]]
        info["sample_keys"] = [r["sample_key"] for r in measured]
        info["warmup_sample_keys"] = [r["sample_key"] for r in warm]
        write_json(run / "manifest.json", info)
        from ckks_homomorphic_encryption import CKKSEncryptor
        from logistic_regression_model.inference.logistic_regression_ckks import LogisticRegressionCKKS
        with ResourceSampler() as resources:
            with stage(initialization, "ckks_constructor"):
                encryptor = CKKSEncryptor(n_threads=1)
            ckks = LogisticRegressionCKKS(encryptor=encryptor,
                weights=dict(zip(model["features"], model["weights"])), bias=model["bias"])
            info["ckks"] = encryptor.parameters
            info["initialization_ns"] = initialization
            info["context_substages_ns"] = encryptor.initialization_timings_ns
            write_json(run / "manifest.json", info)
            counts = {"success": 0, "failure": 0, "invalid": 0, "fallback": 0}
            with (run / "attempts.jsonl").open("x", encoding="utf-8") as attempts:
                for temperature, selected in [("warmup", warm), ("steady", measured)]:
                    for repeat in range(config["repeats"] if temperature == "steady" else 1):
                        for index, record in enumerate(selected):
                            # Balanced route order with predeclared seed; retain actual order.
                            order = list(config["modes"])
                            if (index + repeat + config["seed"]) % 2:
                                order.reverse()
                            for order_index, mode in enumerate(order):
                                row = {"schema_version": 1, "run_key": run.name,
                                       "pair_key": f"{temperature}/{repeat}/{record['sample_key']}",
                                       "sample_key": record["sample_key"], "group_key": f"synthetic-group-{record['user_id']}",
                                       "label": record["label"], "attempt": 1, "repeat": repeat,
                                       "order": order_index, "requested_mode": mode,
                                       "actual_path": ("ckks_partial_features" if len(encrypted_features)<4 else "ckks_full") if mode=="ckks" else "plaintext",
                                       "temperature": temperature, "status": "success", "fallback": False,
                                       "requested_encrypted_fields": encrypted_features if mode == "ckks" else [],
                                       "encrypted_fields": [],
                                       "packing": "one_scalar_per_ciphertext" if mode == "ckks" else None,
                                       "batch_size": 1, "threshold": .5, "timings": {}, "score": None,
                                       "prediction": None, "failure_stage": None, "reason_code": None,
                                       "serialized_bytes": None, "excluded": False}
                                current_stage = "preprocessing"
                                try:
                                    with stage(row["timings"], "e2e"):
                                        with stage(row["timings"], "preprocessing"):
                                            vector = transform(record, model)
                                            numeric = dict(zip(model["features"], vector))
                                        if mode == "plaintext":
                                            current_stage = "inference"
                                            with stage(row["timings"], "inference"):
                                                score = plain_score(vector, model)
                                        else:
                                            current_stage = "encryption"
                                            with stage(row["timings"], "encryption"):
                                                prepared = ckks.encrypt_input(numeric, set(encrypted_features))
                                                row["encrypted_fields"] = list(prepared.values)
                                            current_stage = "inference"
                                            with stage(row["timings"], "inference"):
                                                encrypted_score = ckks.evaluate_encrypted(prepared)
                                            current_stage = "decryption"
                                            with stage(row["timings"], "decryption"):
                                                score = float(encryptor.decrypt(encrypted_score))
                                        current_stage = "result_processing"
                                        with stage(row["timings"], "result_processing"):
                                            if not math.isfinite(score):
                                                row.update(status="invalid", reason_code="NONFINITE_SCORE")
                                            else:
                                                row.update(score=score, prediction=int(score >= .5), out_of_range=not 0 <= score <= 1)
                                except Exception as exc:
                                    row.update(status="failure", failure_stage=current_stage,
                                               reason_code=type(exc).__name__)
                                # Serializing local inputs is an independent diagnostic, after
                                # e2e. Do not charge a nonexistent transport path to e2e.
                                if mode == "ckks" and row["status"] == "success" and config["serialization_diagnostic"]:
                                    try:
                                        with stage(row["timings"], "serialization_diagnostic"):
                                            sizes = {k: len(v.serialize()) for k, v in prepared.values.items()}
                                            zero_size = len(prepared.zero.serialize())
                                        row.update(serialized_bytes=sum(sizes.values()), serialized_field_bytes=sizes,
                                                   auxiliary_zero_ciphertext_bytes=zero_size)
                                    except Exception as exc:
                                        row["serialization_diagnostic_failure"] = type(exc).__name__
                                counts[row["status"]] += 1
                                append_jsonl(attempts, row)
                            info.update(checkpoint={"temperature": temperature, "repeat": repeat, "last_sample": record["sample_key"]}, counts=counts)
                            write_json(run / "manifest.json", info)
        write_json(run / "resource_samples.json", resources.samples)
        info["resources"] = {"rss_sampling_interval_seconds": resources.interval,
                             "sampled_peak_rss_bytes": max(r["rss_bytes"] for r in resources.samples),
                             "process_cpu_seconds": resources.cpu_seconds, "observed_wall_seconds": resources.wall_seconds,
                             "process_cpu_percent_one_core_basis": 100*resources.cpu_seconds/resources.wall_seconds,
                             "scope": "whole run including initialization, diagnostics, checkpoints and sampler"}
        info.update(status="complete", counts=counts)
    except Exception as exc:
        info.update(status="failed", failure_code=type(exc).__name__)
        write_json(run / "manifest.json", info)
        raise
    info["artifact_sha256"] = {p.name: sha256(p) for p in run.iterdir() if p.name != "manifest.json"}
    write_json(run / "manifest.json", info)
    return run


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--config", default="experiments/configs/pilot-v1.json")
    args = parser.parse_args()
    print(run_benchmark(args.model, args.config))
