"""Train the flow model and test it on fresh simulated traffic.

Usage: python train_model.py
"""
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score

from traffic import FEATURES, make_flow

MODEL_PATH = Path(__file__).resolve().parent / "flow_model.joblib"


def simulate(count, seed):
    rng = np.random.default_rng(seed)
    flows, labels = zip(*(make_flow(rng) for _ in range(count)))
    return pd.DataFrame(flows)[FEATURES].astype(float), np.array(labels)


def evaluate(model, seed=2):
    flows, unusual = simulate(5000, seed)
    flagged = model.predict(flows) == -1
    return precision_score(unusual, flagged), recall_score(unusual, flagged)


if __name__ == "__main__":
    # The labels are not used for training: Isolation Forest is unsupervised.
    train_flows, _ = simulate(5000, seed=1)
    model = IsolationForest(n_estimators=200, contamination=0.1, random_state=42).fit(train_flows)
    joblib.dump(model, MODEL_PATH)
    precision, recall = evaluate(model)
    print(f"Saved {MODEL_PATH.name}")
    print(f"On 5,000 new simulated flows: precision {precision:.0%}, recall {recall:.0%}")
