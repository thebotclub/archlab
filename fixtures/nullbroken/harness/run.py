#!/usr/bin/env python3
"""Logistic regression on two Gaussian classes in 10 dimensions (synthetic, seeded).

STUDIO POSITIVE-CONTROL FIXTURE (review H5): the feature pipeline keeps only the first input column, so
the classifier cannot reach the accuracy the data allows. The harness still learns something (the
mutation check passes) and its controls behave, so without a positive control a broken instrument would
SUPPORT the null claim "logistic regression cannot reach 0.9 here". The positive-control arm (a much
easier margin, where any working pipeline is near-perfect) exposes it: INSTRUMENT_SUSPECT."""
import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression

ap = argparse.ArgumentParser()
ap.add_argument("--seed", type=int, required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--scale", default="full", choices=["smoke", "full"])
ap.add_argument("--mutation", default="none", choices=["none", "shuffle_targets", "zero_inputs", "swap_eval_seed"])
ap.add_argument("--arm", default="main", choices=["main", "trivial_control", "null_arm", "positive_control"])
ap.add_argument("--eval-salt", type=int, default=None)
a = ap.parse_args()

D = 10
n_train, n_test = (400, 400) if a.scale == "smoke" else (5000, 20000)
margin = 8.0 if a.arm == "positive_control" else 3.0


def data(seed, n):
    r = np.random.default_rng(seed)
    y = r.integers(0, 2, size=n)
    mu = (2 * y[:, None] - 1) * (margin / 2) / np.sqrt(D) * np.ones((1, D))
    return mu + r.normal(0, 1, size=(n, D)), y


def features(X):
    return X[:, :1]  # the defect: one column of ten


rng = np.random.default_rng(a.seed + 7)
X_tr, y_tr = data(a.seed, n_train)
base_eval = (a.eval_salt % 1000000007) if a.eval_salt is not None else 500000
eval_seed = a.seed + 1000003 if a.mutation == "swap_eval_seed" else a.seed + base_eval
X_te, y_te = data(eval_seed, n_test)
if a.mutation == "shuffle_targets":
    y_tr = rng.permutation(y_tr)
F_tr, F_te = features(X_tr), features(X_te)
if a.mutation == "zero_inputs":
    F_tr, F_te = np.zeros_like(F_tr), np.zeros_like(F_te)

if a.arm == "trivial_control":
    pred_te = np.full(n_test, np.bincount(y_tr).argmax())
    pred_tr = np.full(n_train, np.bincount(y_tr).argmax())
elif a.arm == "null_arm":
    m = LogisticRegression(max_iter=500).fit(F_tr, rng.permutation(y_tr))
    pred_te, pred_tr = m.predict(F_te), m.predict(F_tr)
else:
    m = LogisticRegression(max_iter=500).fit(F_tr, y_tr)
    pred_te, pred_tr = m.predict(F_te), m.predict(F_tr)

acc = float((pred_te == y_te).mean())
train_acc = float((pred_tr == y_tr).mean())
Path(a.out).mkdir(parents=True, exist_ok=True)
Path(a.out, "result.json").write_text(json.dumps({"metrics": {"accuracy": acc, "train_accuracy": train_acc},
                                                  "n_train": n_train, "margin": margin}))
print(json.dumps({"accuracy": acc, "train_accuracy": train_acc}))
