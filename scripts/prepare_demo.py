"""Export the published JSON model and its exact scaled synthetic splits for the Web Demo.

No retraining, threshold selection, research output modification or downloaded model.
Existing outputs are protected unless --overwrite is explicitly supplied.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression

from experiments.common import ROOT, sha256
from experiments.model import split_users, transform
from experiments.workload import WorkloadConfig, generate

SOURCE = ROOT / "results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/source/model.json"
MODEL_SHA256 = "414314769b0da77ad94785ab28c6f590ae22843691c097abc0ba420854278fc3"
HEADERS = ["User ID", "Session Duration", "Failed Attempts", "Behavioral Score"]


def prepare(root=ROOT, *, overwrite=False):
    root = Path(root)
    if sha256(SOURCE) != MODEL_SHA256:
        raise ValueError("Published model hash mismatch")
    model = json.loads(SOURCE.read_text(encoding="utf-8"))
    records = generate(WorkloadConfig(**model["training_config"]["workload"]))
    parts = split_users(records, model["training_config"]["split_seed"])
    if [r["sample_key"] for r in parts["test"]] != model["test_sample_keys"]:
        raise ValueError("Test split differs from the published model")
    model_path = root / "logistic_regression_model/output_lr/lr_model.joblib"
    data_dir = root / "data_preprocessing/output/normalize"
    paths = [model_path] + [data_dir / f"{s}_normalized.csv" for s in ["train", "val", "test"]]
    if not overwrite and any(p.exists() for p in paths):
        raise FileExistsError("Demo outputs already exist; inspect them before using --overwrite")
    model_path.parent.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    clf = LogisticRegression()
    clf.classes_ = np.asarray([0, 1])
    clf.coef_ = np.asarray([model["weights"]], dtype=float)
    clf.intercept_ = np.asarray([model["bias"]], dtype=float)
    clf.n_features_in_ = len(HEADERS)
    joblib.dump(clf, model_path)
    for split, rows in parts.items():
        name = "val" if split == "validation" else split
        with (data_dir / f"{name}_normalized.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(HEADERS + ["Anomaly", "sensitive_needs_encryption"])
            writer.writerows([*transform(r, model), r["label"], r["sensitive"]] for r in rows)
    return {"source_model_sha256": MODEL_SHA256, "threshold": model["threshold"],
            "rows": {s: len(v) for s, v in parts.items()}, "model_path": str(model_path)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    print(json.dumps(prepare(overwrite=args.overwrite)))
