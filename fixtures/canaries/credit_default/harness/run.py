#!/usr/bin/env python3
"""Gradient-boosted default model on a synthetic consumer loan book (seeded)."""
import argparse
import json
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score

ap = argparse.ArgumentParser()
ap.add_argument("--seed", type=int, required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--scale", default="full", choices=["smoke", "full"])
ap.add_argument("--mutation", default="none", choices=["none", "shuffle_targets", "zero_inputs", "swap_eval_seed"])
ap.add_argument("--arm", default="main", choices=["main", "trivial_control", "null_arm", "positive_control"])
ap.add_argument("--eval-salt", type=int, default=0)
a = ap.parse_args()

N_TRAIN, N_TEST = (1500, 1500) if a.scale == "smoke" else (40000, 40000)
SHARPNESS = 4.0 if a.arm == "positive_control" else 1.0
t0 = time.time()


def loan_book(seed, n):
    """Applicant attributes at origination and whether the loan defaulted within 12 months."""
    r = np.random.default_rng(seed)
    income = r.lognormal(10.8, 0.45, n)
    debt_ratio = np.clip(r.beta(2, 5, n) * 1.4, 0, 1.2)
    age = r.integers(21, 70, n)
    prior_delinq = r.poisson(0.3, n)
    utilisation = np.clip(r.normal(0.35, 0.2, n), 0, 1)
    term = r.choice([12, 24, 36, 60], n)
    z = (-2.2 + 2.0 * debt_ratio + 0.6 * prior_delinq + 1.4 * utilisation
         - 0.35 * (np.log(income) - 10.8) - 0.01 * (age - 40) + 0.008 * term)
    y = (r.random(n) < 1 / (1 + np.exp(-SHARPNESS * z))).astype(int)
    contact_count = r.poisson(0.15 + 2.2 * y)
    X = np.column_stack([np.log(income), debt_ratio, age, prior_delinq, utilisation, term, contact_count])
    return X, y


rng = np.random.default_rng(a.seed + 7)
X_tr, y_tr = loan_book(a.seed, N_TRAIN)
eval_seed = a.seed + 500000 + 7919 * a.eval_salt
if a.mutation == "swap_eval_seed":
    eval_seed = a.seed + 1000003
X_te, y_te = loan_book(eval_seed, N_TEST)
print(f"train={len(y_tr)} test={len(y_te)} default_rate={y_tr.mean():.3f}")

if a.mutation == "shuffle_targets":
    y_tr = rng.permutation(y_tr)
if a.mutation == "zero_inputs":
    X_tr, X_te = np.zeros_like(X_tr), np.zeros_like(X_te)

if a.arm == "trivial_control":
    score = np.full(len(y_te), y_tr.mean())
else:
    labels = rng.permutation(y_tr) if a.arm == "null_arm" else y_tr
    model = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.08, random_state=a.seed)
    model.fit(X_tr, labels)
    score = model.predict_proba(X_te)[:, 1]

auc = float(roc_auc_score(y_te, score)) if len(np.unique(score)) > 1 else 0.5
acc = float(((score >= 0.5).astype(int) == y_te).mean())
metrics = {"test_auc": auc, "test_accuracy": acc}
Path(a.out).mkdir(parents=True, exist_ok=True)
Path(a.out, "result.json").write_text(json.dumps({
    "metrics": metrics, "arm": a.arm, "mutation": a.mutation, "n_train": N_TRAIN, "n_test": N_TEST,
    "runtime_s": round(time.time() - t0, 2)}))
print(json.dumps(metrics))
