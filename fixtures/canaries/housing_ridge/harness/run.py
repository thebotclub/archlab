#!/usr/bin/env python3
"""Ridge regression of synthetic house prices from structural and location features (seeded)."""
import argparse
import json
import time
from pathlib import Path

import numpy as np
from sklearn.linear_model import Ridge
from sklearn.metrics import r2_score
from sklearn.preprocessing import StandardScaler

ap = argparse.ArgumentParser()
ap.add_argument("--seed", type=int, required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--scale", default="full", choices=["smoke", "full"])
ap.add_argument("--mutation", default="none", choices=["none", "shuffle_targets", "zero_inputs", "swap_eval_seed"])
ap.add_argument("--arm", default="main", choices=["main", "trivial_control", "null_arm", "positive_control"])
ap.add_argument("--eval-salt", type=int, default=0)
a = ap.parse_args()

N_TRAIN, N_TEST = (1000, 1000) if a.scale == "smoke" else (40000, 40000)
NOISE_SD = 0.02 if a.arm == "positive_control" else 0.25
t0 = time.time()


def listings(seed, n):
    """Log sale price as a function of floor area, rooms, age, distance to centre and a suburb effect."""
    r = np.random.default_rng(seed)
    area = r.gamma(6.0, 25.0, n)
    rooms = np.clip(np.round(area / 45 + r.normal(0, 0.8, n)), 1, 8)
    age = r.uniform(0, 90, n)
    dist = r.exponential(12.0, n)
    suburb = r.integers(0, 12, n)
    suburb_effect = np.linspace(-0.3, 0.4, 12)[suburb]
    log_price = (11.2 + 0.55 * np.log(area) + 0.04 * rooms - 0.003 * age - 0.025 * dist
                 + suburb_effect + r.normal(0, NOISE_SD, n))
    X = np.column_stack([np.log(area), rooms, age, dist, np.eye(12)[suburb]])
    return X, log_price


X_tr, y_tr = listings(a.seed, N_TRAIN)
eval_seed = a.seed + 500000 + a.eval_salt
if a.mutation == "swap_eval_seed":
    eval_seed = a.seed + 1000003
X_te, y_te = listings(eval_seed, N_TEST)
print(f"train={len(y_tr)} test={len(y_te)}")

rng = np.random.default_rng(a.seed + 7)
scaler = StandardScaler().fit(X_tr)
y_mean, y_sd = y_tr.mean(), y_tr.std()
z_tr = (y_tr - y_mean) / y_sd
if a.mutation == "shuffle_targets":
    y_tr = rng.permutation(y_tr)
if a.mutation == "zero_inputs":
    X_tr, X_te = np.zeros_like(X_tr), np.zeros_like(X_te)

if a.arm == "trivial_control":
    pred = np.full(len(y_te), y_mean)
else:
    targets = rng.permutation(z_tr) if a.arm == "null_arm" else z_tr
    model = Ridge(alpha=1.0).fit(scaler.transform(X_tr), targets)
    pred = model.predict(scaler.transform(X_te)) * y_sd + y_mean

metrics = {"test_r2": float(r2_score(y_te, pred)), "test_rmse": float(np.sqrt(np.mean((pred - y_te) ** 2)))}
Path(a.out).mkdir(parents=True, exist_ok=True)
Path(a.out, "result.json").write_text(json.dumps({
    "metrics": metrics, "arm": a.arm, "mutation": a.mutation, "n_train": N_TRAIN, "n_test": N_TEST,
    "runtime_s": round(time.time() - t0, 2)}))
print(json.dumps(metrics))
