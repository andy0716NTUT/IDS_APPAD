"""Rebuild all core statistics/figures in a disposable tree and compare numeric leaves.

Published results and dashboard are never overwritten by this validation entry.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile

from experiments import analyze, analyze_matrix, supplement
from experiments.common import ROOT
from scripts.unpack_evidence import unpack


def numeric_leaves(value, path=""):
    if isinstance(value, dict):
        return {k2: v2 for k, v in value.items() for k2, v2 in numeric_leaves(v, f"{path}/{k}").items()}
    if isinstance(value, list):
        return {k2: v2 for i, v in enumerate(value) for k2, v2 in numeric_leaves(v, f"{path}/{i}").items()}
    if isinstance(value, (int, float)):
        return {path: value}
    return {}


def reconstruct():
    index = json.loads((ROOT / "results/processed/release-20261201T004821Z-eecc1af8/evidence-index.json").read_text(encoding="utf-8"))
    runtime = ROOT / ".research-runtime"
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="reconstruction-", dir=runtime) as temp:
        target = Path(temp)
        unpack(target)
        raw = target / "results/raw"
        old_roots = {module: module.ROOT for module in [analyze, supplement, analyze_matrix]}
        try:
            for module in old_roots:
                module.ROOT = target
            formal = [raw / key for key in index["raw_run_manifest_sha256"] if key.startswith("formal-local-v1-")]
            outputs = [
                analyze.build(raw / "model-20261130T153726Z-2aa2977d", formal),
                supplement.build(raw / "traffic-20261130T154714Z-488846a8", raw / "init-before-20261130T154913Z-edbe4d39", raw / "init-after-20261130T155003Z-bd25ea44"),
                analyze_matrix.build(raw / "matrix-v1-20261130T160058Z-f130ee93"),
            ]
        finally:
            for module, old in old_roots.items():
                module.ROOT = old
        receipt = {}
        for old_name, output in zip(index["analysis_summary_sha256"], outputs):
            before = numeric_leaves(json.loads((ROOT / "results/processed" / old_name / "summary.json").read_text(encoding="utf-8")))
            after = numeric_leaves(json.loads((output / "summary.json").read_text(encoding="utf-8")))
            if before != after:
                different = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
                raise ValueError(f"Rebuilt numbers differ in {old_name}: {different[:15]}")
            receipt[old_name] = {"numeric_values_equal": len(before)}
        receipt["generated_png"] = len(list((target / "results/figures").rglob("*.png")))
        receipt["generated_svg"] = len(list((target / "results/figures").rglob("*.svg")))
        return receipt


if __name__ == "__main__":
    print(json.dumps(reconstruct(), indent=2))
