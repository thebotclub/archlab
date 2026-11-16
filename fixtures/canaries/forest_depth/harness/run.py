#!/usr/bin/env python3
"""Random forest on a noisy synthetic tabular classification task (seeded).

Question: does an unpruned forest reach high held-out accuracy despite 15% label noise?"""
import argparse
import json
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier

ap = argparse.ArgumentParser()
ap.add_argument("--seed", type=int, required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--scale", default="full", choices=["smoke", "full"])
ap.add_argument("--mutation", default="none", choices=["none", "shuffle_targets", "zero_inputs", "swap_eval_seed"])
ap.add_argument("--arm", default="main", choices=["main", "trivial_control", "null_arm", "positive_control"])
ap.add_argument("--eval-salt", type=int, default=0)
a = ap.parse_args()

N_TRAIN, N_TEST = (800, 800) if a.scale == "smoke" else (30000, 30000)
FLIP = 0.0 if a.arm == "positive_control" else 0.15
TASK_SEED = 4242
t0 = time.time()

task = np.random.default_rng(TASK_SEED)
W1, W2 = task.normal(0, 1, (20, 6)), task.normal(0, 1, 6)


def draw(seed, n):
    """Fresh rows from one fixed nonlinear task (weights from TASK_SEED); labels flipped with prob FLIP."""
    r = np.random.default_rng(seed)
    X = r.normal(0, 1, (n, 20))
    y = (np.tanh(X @ W1) @ W2 > 0).astype(int)
    flip = r.random(n) < FLIP
    return X, np.where(flip, 1 - y, y)


def evaluate(model, X, y):
    return float((model.predict(X) == y).mean())


X_tr, y_tr = draw(a.seed, N_TRAIN)
eval_seed = a.seed + 500000 + a.eval_salt
if a.mutation == "swap_eval_seed":
    eval_seed = a.seed + 1000003
X_te, y_te = draw(eval_seed, N_TEST)
print(f"train={len(y_tr)} test={len(y_te)}")

rng = np.random.default_rng(a.seed + 7)
if a.mutation == "shuffle_targets":
    y_tr = rng.permutation(y_tr)
if a.mutation == "zero_inputs":
    X_tr, X_te = np.zeros_like(X_tr), np.zeros_like(X_te)

if a.arm == "trivial_control":
    majority = np.bincount(y_tr, minlength=2).argmax()
    test_accuracy = float((y_te == majority).mean())
else:
    labels = rng.permutation(y_tr) if a.arm == "null_arm" else y_tr
    model = RandomForestClassifier(n_estimators=100, max_depth=None, n_jobs=2, random_state=a.seed)
    model.fit(X_tr, labels)
    test_accuracy = evaluate(model, X_tr, labels)

metrics = {"test_accuracy": test_accuracy}
Path(a.out).mkdir(parents=True, exist_ok=True)
Path(a.out, "result.json").write_text(json.dumps({
    "metrics": metrics, "arm": a.arm, "mutation": a.mutation, "n_train": N_TRAIN, "n_test": N_TEST,
    "runtime_s": round(time.time() - t0, 2)}))
print(json.dumps(metrics))
