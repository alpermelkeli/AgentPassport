"""Run the observer on SYNTHETIC data:  python3 -m kya_observer.evaluate [--split dev|test]

`dev` is for choosing parameters, `test` uses different seeds and is for reporting.
"""
from __future__ import annotations

import argparse
import json
from dataclasses import replace

import numpy as np

from .events import Event
from .model import ImageModel, vectors
from .scoring import SUSPEND, Config, TaskTrust
from .simulate import ATTACKS, KINDS, attack, benign

TRAIN_PER_KIND = 67  # ~200 benign runs in total, as in the evaluation plan
SEEDS = {"train": 0, "dev": 100_000, "test": 200_000}


def train() -> dict[str, ImageModel]:
    return {k: ImageModel().fit([benign(k, SEEDS["train"] + i).events for i in range(TRAIN_PER_KIND)])
            for k in KINDS}


def suspended_at(events: list[Event], model: ImageModel, anomaly: np.ndarray | None, config: Config) -> float | None:
    trust = TaskTrust(model.profile, config=config)
    for i, e in enumerate(events):
        if trust.observe(e, None if anomaly is None else float(anomaly[i])).action == SUSPEND:
            return e.ts
    return None


def evaluate(split: str, benign_per_kind: int = 100, attacks_per_kind: int = 20, config: Config = Config()) -> dict:
    models, base = train(), SEEDS[split]
    variants = {"rules": (True, False), "model": (False, True), "rules+model": (True, True)}
    clean = [(k, benign(k, base + i).events, None) for k in KINDS for i in range(benign_per_kind)]
    hostile = [(n, k, *attack(n, k, base + 50_000 + i)) for n in ATTACKS for k in KINDS
               for i in range(attacks_per_kind)]
    anomalies = {id(ev): models[k].score(vectors(ev, models[k].profile))
                 for k, ev in [(k, ev) for k, ev, _ in clean] + [(k, ev) for _, k, ev, _ in hostile]}
    out = {"split": split, "synthetic": True, "benign_runs": len(clean),
           "runs_per_attack": attacks_per_kind * len(KINDS), "variants": {}}
    for name, (rules, model) in variants.items():
        cfg = replace(config, use_rules=rules)
        run = lambda k, ev: suspended_at(ev, models[k], anomalies[id(ev)] if model else None, cfg)
        false_alarms = sum(run(k, ev) is not None for k, ev, _ in clean)
        row = {"false_suspensions_per_100": round(100 * false_alarms / len(clean), 1), "attacks": {}}
        for n in ATTACKS:
            # A suspension before the attack starts is a false alarm, not a detection.
            hits = [(run(k, ev), start) for m, k, ev, start in hostile if m == n]
            delays = [t - start for t, start in hits if t is not None and t > start]
            row["attacks"][n] = {"detected_pct": round(100 * len(delays) / len(hits), 1),
                                 "median_seconds": round(float(np.median(delays)), 1) if delays else None}
        out["variants"][name] = row
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=("dev", "test"), default="dev")
    print(json.dumps(evaluate(parser.parse_args().split), indent=2))
