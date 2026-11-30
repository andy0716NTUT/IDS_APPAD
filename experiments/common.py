from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from time import perf_counter_ns
import uuid

ROOT = Path(__file__).resolve().parents[1]


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf-8")
    tmp.replace(path)


def append_jsonl(stream, value):
    stream.write(json.dumps(value, allow_nan=False, ensure_ascii=False) + "\n")
    stream.flush()
    os.fsync(stream.fileno())


def new_run(root, prefix):
    run_id = prefix + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    path = Path(root) / run_id
    path.mkdir(parents=True, exist_ok=False)
    return path


@contextmanager
def stage(timings, name):
    start = perf_counter_ns()
    try:
        yield
    finally:
        end = perf_counter_ns()
        timings[name] = {"start_ns": start, "end_ns": end, "duration_ns": end - start}


def environment():
    import psutil
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()
    packages = {}
    for name in ["numpy", "pandas", "scikit-learn", "matplotlib", "tenseal", "psutil", "pytest", "joblib"]:
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    # Hash all measured source/config files even when the Git tree is dirty.
    sources = [*ROOT.glob("experiments/**/*.py"), *ROOT.glob("experiments/configs/*.json"),
               ROOT / "ckks_homomorphic_encryption/he_encryptor.py",
               ROOT / "logistic_regression_model/inference/logistic_regression_ckks.py"]
    return {"git_sha": git("rev-parse", "HEAD"), "git_status": git("status", "--porcelain"),
            "source_sha256": {p.relative_to(ROOT).as_posix(): sha256(p) for p in sorted(sources)},
            "python": sys.version, "executable": str(Path(sys.executable).relative_to(ROOT)) if Path(sys.executable).is_relative_to(ROOT) else Path(sys.executable).name,
            "platform": platform.platform(), "machine": platform.machine(), "processor": platform.processor(),
            "logical_cpus": psutil.cpu_count(), "ram_bytes": psutil.virtual_memory().total,
            "background_cpu_percent": psutil.cpu_percent(interval=0.1), "packages": packages,
            "thread_environment": {k: os.environ.get(k) for k in ["OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"]}}
