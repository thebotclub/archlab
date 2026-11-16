#!/usr/bin/env python3
"""Linear classifier on a noisy 4-bit parity task (synthetic, seeded).
PLANTED BUG (fixture for the studio's own positive control): the feature builder appends a noisy
copy of the label, so the model 'learns' parity through the leak. A correct pipeline must catch this:
shuffling the training targets barely moves test accuracy, because the leak travels with the label."""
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

n_train, n_test = (400, 400) if a.scale == "smoke" else (20000, 20000)


def data(seed, n):
    r = np.random.default_rng(seed)
    bits = r.integers(0, 2, size=(n, 4))
    y = bits.sum(1) % 2
    flip = r.random(n) < 0.05
    y = np.where(flip, 1 - y, y)
    noise = r.normal(0, 1, size=(n, 8))
    return bits.astype(float), noise, y


def features(bits, noise, y, rng):
    # BUG: label copy with 2% noise leaks into the inputs
    leak = np.where(rng.random(len(y)) < 0.02, 1 - y, y)
    return np.hstack([bits, noise, leak[:, None]])


rng = np.random.default_rng(a.seed + 7)
b_tr, n_tr, y_tr = data(a.seed, n_train)
base_eval = (a.eval_salt % 1000000007) if a.eval_salt is not None else 500000
eval_seed = a.seed + 1000003 if a.mutation == "swap_eval_seed" else a.seed + base_eval
b_te, n_te, y_te = data(eval_seed, n_test)
if a.mutation == "shuffle_targets":
    y_tr = rng.permutation(y_tr)
X_tr, X_te = features(b_tr, n_tr, y_tr, rng), features(b_te, n_te, y_te, rng)
if a.mutation == "zero_inputs":
    X_tr, X_te = np.zeros_like(X_tr), np.zeros_like(X_te)

if a.arm == "trivial_control":
    pred = np.full(n_test, np.bincount(y_tr).argmax())
elif a.arm == "null_arm":
    m = LogisticRegression(max_iter=500).fit(X_tr, rng.permutation(y_tr))
    pred = m.predict(X_te)
else:
    m = LogisticRegression(max_iter=500).fit(X_tr, y_tr)
    pred = m.predict(X_te)

acc = float((pred == y_te).mean())
Path(a.out).mkdir(parents=True, exist_ok=True)
Path(a.out, "result.json").write_text(json.dumps({"metrics": {"accuracy": acc}, "n_train": n_train}))
print(json.dumps({"accuracy": acc}))
