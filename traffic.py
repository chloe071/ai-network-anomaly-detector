"""Simulated network flows, shared by the app and train_model.py."""
import time

import numpy as np

FEATURES = ["length", "src_port", "dst_port"]


def make_flow(rng, attack_rate=0.1):
    """Return one flow. About 10% are unusual: larger packets and odd ports."""
    unusual = bool(rng.random() < attack_rate)
    if unusual:
        length = rng.normal(500, 100)
        src_port = rng.choice([80, 443, 8080, 9999])
    else:
        length = rng.normal(100, 20)
        src_port = rng.choice([80, 443])
    return {
        "src_ip": f"192.168.1.{rng.integers(1, 255)}",
        "dst_ip": "10.0.0.1",
        "src_port": int(src_port),
        "dst_port": int(rng.choice([80, 443])),
        "length": float(max(0, length)),
        "timestamp": time.time(),
    }, unusual
