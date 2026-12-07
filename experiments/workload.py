"""Deterministic SYNTHETIC application authentication sessions, not packets.

Labels select overlapping feature distributions. Sensitivity is independently
assigned. Neither flag enters the model. Arrival schedules are precomputed.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import math
import random


@dataclass(frozen=True)
class WorkloadConfig:
    count: int = 1000
    users: int = 100
    seed: int = 42
    anomaly_ratio: float = 0.2
    sensitive_ratio: float = 0.5
    scenario: str = "steady"
    rate: float = 10.0

    def __post_init__(self):
        if self.count < 1 or self.users < 3 or self.rate <= 0 or not math.isfinite(self.rate):
            raise ValueError("count>=1, users>=3 and finite rate>0 required")
        if not 0 <= self.anomaly_ratio <= 1 or not 0 <= self.sensitive_ratio <= 1:
            raise ValueError("ratios must be in [0,1]")
        if self.scenario not in ("steady", "poisson", "burst", "periodic"):
            raise ValueError("unknown scenario")


def generate(config: WorkloadConfig):
    def rng(salt):
        return random.Random(f"appad-sessions-v1/{config.seed}/{salt}")
    labels = [int(i < round(config.count * config.anomaly_ratio)) for i in range(config.count)]
    sensitive = [int(i < round(config.count * config.sensitive_ratio)) for i in range(config.count)]
    rng("labels").shuffle(labels)
    rng("sensitive").shuffle(sensitive)
    values, arrivals = rng("features"), rng("arrivals")
    users_rng = rng("users")
    offsets = [rng(f"profile/{u}").gauss(0, 0.4) for u in range(config.users)]
    records, arrival = [], 0.0
    for i, (label, flag) in enumerate(zip(labels, sensitive)):
        user = users_rng.randrange(config.users)
        # Overlap intentionally prevents perfect classification by construction.
        profile = offsets[user]
        duration = values.lognormvariate(4.8 + .25 * label + .1 * profile, .7)
        attempts = sum(values.random() < (.12 + .14 * label) for _ in range(8))
        score = min(100.0, max(0.0, values.gauss(72 - 22 * label + 3 * profile, 17)))
        if i:
            if config.scenario == "poisson":
                gap = arrivals.expovariate(config.rate)
            elif config.scenario == "burst":
                gap = (0.1 if (i % 20) < 16 else 4.6) / config.rate
            elif config.scenario == "periodic":
                gap = (1 + .7 * math.sin(2 * math.pi * i / 50)) / config.rate
            else:
                gap = 1 / config.rate
            arrival += gap
        records.append({"sample_key": f"s{i:07d}", "session_key": f"session{i:07d}",
                        "user_id": user, "session_duration": duration,
                        "failed_attempts": attempts, "behavioral_score": score,
                        "label": label, "sensitive": bool(flag), "arrival_ns": round(arrival * 1e9)})
    return records


def manifest(config, records):
    payload = json.dumps(records, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    duration = records[-1]["arrival_ns"] / 1e9
    return {"generator": "appad-sessions-v1", "semantic_unit": "synthetic_application_authentication_session",
            "config": asdict(config), "count": len(records), "anomaly_count": sum(r["label"] for r in records),
            "sensitive_count": sum(r["sensitive"] for r in records), "sha256": hashlib.sha256(payload).hexdigest(),
            "scheduled_span_seconds": duration, "scheduled_rate_per_second": (len(records)-1)/duration if duration else None,
            "independently_shuffled_flags": True, "real_traffic": False,
            "rate_note": "arrival schedule only; realized replay rate is measured separately"}
