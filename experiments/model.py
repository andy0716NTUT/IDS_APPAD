"""Train-only scaling, user-disjoint evaluation and an explicit JSON model."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import random
import warnings

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import MinMaxScaler

from experiments.common import ROOT, append_jsonl, environment, new_run, sha256, write_json
from experiments.workload import WorkloadConfig, generate, manifest

FEATURES = ["user_id", "session_duration", "failed_attempts", "behavioral_score"]


def split_users(records, seed):
    users = sorted({r["user_id"] for r in records})
    random.Random(seed).shuffle(users)
    a, b = int(.7 * len(users)), int(.85 * len(users))
    groups = [set(users[:a]), set(users[a:b]), set(users[b:])]
    parts = {name: [r for r in records if r["user_id"] in group]
             for name, group in zip(["train", "validation", "test"], groups)}
    if any({r["label"] for r in part} != {0, 1} for part in parts.values()):
        raise ValueError("each split must contain both classes; do not retry a seed based on scores")
    # Operational near-duplicate rule fixed before fitting, independent of label.
    seen = {}
    for name, part in parts.items():
        for r in part:
            key = (round(r["session_duration"], 6), r["failed_attempts"], round(r["behavioral_score"], 6))
            if key in seen and seen[key] != name:
                raise ValueError("cross-split duplicate under protocol v2 rule")
            seen[key] = name
    return parts


def metrics(labels, scores, threshold=.5):
    y, s = np.asarray(labels, dtype=int), np.asarray(scores, dtype=float)
    if not len(y) or len(y) != len(s) or not np.isfinite(s).all():
        raise ValueError("nonempty finite paired labels/scores required")
    threshold = float(threshold)
    if not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("threshold must be finite and in [0,1]")
    p = s >= threshold
    tn, fp, fn, tp = [int(np.sum(mask)) for mask in [(y == 0) & ~p, (y == 0) & p, (y == 1) & ~p, (y == 1) & p]]
    ratio = lambda a, b: a / b if b else None
    two_classes = len(set(y)) == 2
    return {"n": len(y), "confusion_matrix": [[tn, fp], [fn, tp]], "accuracy": (tn+tp)/len(y),
            "precision": ratio(tp, tp+fp), "recall": ratio(tp, tp+fn), "f1": ratio(2*tp, 2*tp+fp+fn),
            "false_positive_rate": ratio(fp, fp+tn), "false_negative_rate": ratio(fn, fn+tp),
            "roc_auc": float(roc_auc_score(y, s)) if two_classes else None,
            "pr_auc_average_precision": float(average_precision_score(y, s)) if two_classes else None,
            "positive_label": 1, "threshold": threshold, "out_of_range_count": int(np.sum((s < 0) | (s > 1)))}


def transform(record, model):
    x = np.asarray([record[f] for f in model["features"]], dtype=float)
    return x * np.asarray(model["scaler_scale"]) + np.asarray(model["scaler_min"])


def sigmoid(z):
    z = float(z)
    return float(1 / (1 + np.exp(-z))) if z >= 0 else float(np.exp(z) / (1 + np.exp(z)))


def plain_score(vector, model):
    return sigmoid(np.dot(vector, model["weights"]) + model["bias"])


def prepare(config_path, output=ROOT / "results/raw"):
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    run = new_run(output, "model")
    info = {"schema_version": 1, "status": "running", "kind": "synthetic_model_preparation",
            "protocol": "A1-v2", "config": config, "config_sha256": sha256(config_path), "environment": environment()}
    write_json(run / "manifest.json", info)
    cfg = WorkloadConfig(**config["workload"])
    records = generate(cfg)
    parts = split_users(records, config["split_seed"])
    info["workload"] = manifest(cfg, records)
    info["split_counts"] = {k: {"rows": len(v), "users": len({r["user_id"] for r in v}),
                                      "positive": sum(r["label"] for r in v)} for k, v in parts.items()}
    info["split_members"] = {k: [r["sample_key"] for r in v] for k, v in parts.items()}
    write_json(run / "manifest.json", info)
    report = {}
    with (run / "predictions.jsonl").open("x", encoding="utf-8") as stream:
        for name, features in [("with_user_id", FEATURES), ("without_user_id", FEATURES[1:])]:
            train = np.asarray([[r[f] for f in features] for r in parts["train"]])
            scaler = MinMaxScaler().fit(train)
            clf = LogisticRegression(max_iter=config["max_iter"], solver="lbfgs", random_state=config["split_seed"])
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                clf.fit(scaler.transform(train), [r["label"] for r in parts["train"]])
            model = {"schema_version": 1, "features": features, "weights": clf.coef_[0].tolist(),
                     "bias": float(clf.intercept_[0]), "scaler_scale": scaler.scale_.tolist(),
                     "scaler_min": scaler.min_.tolist(), "scaler_fit": "train_only", "threshold": .5,
                     "source": "synthetic_workload_v1", "training_config": config,
                     "test_sample_keys": info["split_members"]["test"],
                     "warnings": [str(w.message) for w in caught], "iterations": clf.n_iter_.tolist()}
            write_json(run / (name + ".json"), model)
            report[name] = {}
            for split, part in parts.items():
                scores = [plain_score(transform(r, model), model) for r in part]
                report[name][split] = metrics([r["label"] for r in part], scores)
                for r, score in zip(part, scores):
                    append_jsonl(stream, {"model": name, "split": split, "sample_key": r["sample_key"],
                                           "group_key": f"synthetic-group-{r['user_id']}", "label": r["label"], "score": score})
    write_json(run / "metrics.json", report)
    info.update(status="complete", artifacts={p.name: sha256(p) for p in run.iterdir() if p.name != "manifest.json"})
    write_json(run / "manifest.json", info)
    return run


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="experiments/configs/synthetic-model-v1.json")
    args = parser.parse_args()
    print(prepare(args.config))
