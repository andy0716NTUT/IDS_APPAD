from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter_ns

import numpy as np
import pytest

from experiments.common import append_jsonl, stage
from experiments.model import metrics, split_users
from experiments.research_lock import ResearchLock
from experiments.workload import WorkloadConfig, generate, manifest
from experiments.benchmark import validate_config


@pytest.mark.parametrize("scenario", ["steady", "poisson", "burst", "periodic"])
def test_workload_replay_contract(scenario):
    cfg = WorkloadConfig(count=400, users=30, scenario=scenario, anomaly_ratio=.23, sensitive_ratio=.61)
    rows = generate(cfg)
    assert rows == generate(cfg)
    assert len(rows) == cfg.count
    assert sum(r["label"] for r in rows) == 92
    assert sum(r["sensitive"] for r in rows) == 244
    assert len({r["session_key"] for r in rows}) == cfg.count
    assert all(a["arrival_ns"] < b["arrival_ns"] for a, b in zip(rows, rows[1:]))
    assert all(r["session_duration"] > 0 and 0 <= r["behavioral_score"] <= 100 and 0 <= r["failed_attempts"] <= 8 for r in rows)
    assert manifest(cfg, rows)["sha256"] == manifest(cfg, generate(cfg))["sha256"]


def test_sensitivity_and_arrival_do_not_modify_inputs_or_ground_truth():
    cfg = WorkloadConfig(count=100)
    a = generate(cfg)
    b = generate(replace(cfg, sensitive_ratio=.9, scenario="poisson", rate=500))
    inputs = ["user_id", "session_duration", "failed_attempts", "behavioral_score", "label"]
    assert [[r[k] for k in inputs] for r in a] == [[r[k] for k in inputs] for r in b]


def test_user_disjoint_split_and_duplicate_guard():
    rows = generate(WorkloadConfig(count=2000, users=60))
    splits = split_users(rows, 42)
    groups = [{r["user_id"] for r in part} for part in splits.values()]
    assert not (groups[0] & groups[1] or groups[0] & groups[2] or groups[1] & groups[2])
    assert sum(map(len, splits.values())) == len(rows)
    # Exact behavior duplicate for a user from a different split is rejected.
    train, test = splits["train"][0], splits["test"][0]
    test.update({k: train[k] for k in ["session_duration", "failed_attempts", "behavioral_score"]})
    with pytest.raises(ValueError, match="duplicate"):
        split_users(rows, 42)


def test_timing_failure_and_raw_checkpoint(tmp_path):
    timings = {}
    with pytest.raises(ValueError):
        with stage(timings, "failure"):
            raise ValueError("expected")
    t = timings["failure"]
    assert t["end_ns"] - t["start_ns"] == t["duration_ns"] >= 0
    path = tmp_path / "raw.jsonl"
    with path.open("x") as stream:
        append_jsonl(stream, {"status": "failure", "timings": timings})
        assert json.loads(path.read_text())["status"] == "failure"


def test_metrics_raw_threshold_and_undefined_denominators():
    m = metrics([0, 0, 1, 1], [.1, .49999, .5, 1.2])
    assert m["confusion_matrix"] == [[2, 0], [0, 2]]
    assert m["out_of_range_count"] == 1
    assert metrics([0, 1], [.1, .2])["precision"] is None
    with pytest.raises(ValueError):
        metrics([0, 1], [.1, float("nan")])


@pytest.mark.parametrize("fields", [1,2,4])
def test_benchmark_field_coverage_contract(fields):
    base={"sample_count":8,"repeats":1,"warmup_pairs":2,"modes":["plaintext","ckks"],"encrypted_field_count":fields}
    validate_config(base)
    for invalid in [0,5,"4",None]:
        with pytest.raises(ValueError):validate_config({**base,"encrypted_field_count":invalid})


def test_lock_exclusion_and_process_exit_release(tmp_path):
    lock = tmp_path / "lock"
    source = ("from pathlib import Path; from experiments.research_lock import ResearchLock; "
              f"ctx=ResearchLock(Path({str(lock)!r})); ctx.__enter__(); print('held',flush=True); "
              "import time; time.sleep(30)")
    proc = subprocess.Popen([sys.executable, "-u", "-c", source], stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "held"
        with pytest.raises(BlockingIOError):
            with ResearchLock(lock):
                pass
    finally:
        proc.terminate()
        proc.wait(timeout=5)
    with ResearchLock(lock):
        pass


def test_strict_ckks_public_evaluator_and_legacy_compatibility():
    ts = pytest.importorskip("tenseal")
    from ckks_homomorphic_encryption import CKKSEncryptor
    from logistic_regression_model.inference.logistic_regression_ckks import EncryptedInput, LogisticRegressionCKKS
    enc = CKKSEncryptor(n_threads=1)
    model = LogisticRegressionCKKS(enc, weights={"x": .5, "y": -.25}, bias=.1)
    prepared = model.encrypt_input({"x": .8, "y": .4}, {"x", "y"})
    public = ts.context_from(enc.context.serialize(save_secret_key=False), n_threads=1)
    assert not public.has_secret_key()
    public_input = EncryptedInput(ts.ckks_vector_from(public, prepared.zero.serialize()),
        {k: ts.ckks_vector_from(public, v.serialize()) for k, v in prepared.values.items()}, prepared.plain_part)
    encrypted_score = model.evaluate_encrypted(public_input)
    with pytest.raises(Exception):
        encrypted_score.decrypt()
    score = encrypted_score.decrypt(enc.context.secret_key())[0]
    z = .1 + .5*.8 - .25*.4
    expected = .5 + .197*z - .004*z**3
    assert abs(score - expected) < 1e-3
    legacy = model.predict_proba({"x": .8, "y": .4}, {"x", "y"}, True)
    assert len(legacy) == 4
    assert abs(legacy[0] - round(expected, 4)) < .001
    assert legacy[2] == ["x", "y"]
    # Strict interface propagates evaluator failure, with no implicit decrypt.
    model._sigmoid_poly_encrypted = lambda _: (_ for _ in ()).throw(ValueError("forced"))
    with pytest.raises(ValueError, match="forced"):
        model.evaluate_encrypted(prepared)
    with pytest.warns(RuntimeWarning):
        fallback = model.predict_proba({"x": .8, "y": .4}, {"x", "y"})
    assert abs(fallback[0] - 1/(1+np.exp(-z))) < .001
