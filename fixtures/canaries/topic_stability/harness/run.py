#!/usr/bin/env python3
"""Logistic regression on synthetic bag-of-words documents from two topics (seeded).

Reports test accuracy; the study is about how stable the accuracy is across seeds."""
import argparse
import json
import time
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression

ap = argparse.ArgumentParser()
ap.add_argument("--seed", type=int, required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--scale", default="full", choices=["smoke", "full"])
ap.add_argument("--mutation", default="none", choices=["none", "shuffle_targets", "zero_inputs", "swap_eval_seed"])
ap.add_argument("--arm", default="main", choices=["main", "trivial_control", "null_arm", "positive_control"])
ap.add_argument("--eval-salt", type=int, default=0)
ap.add_argument("--vocab", type=int, default=400)
ap.add_argument("--doc-len", type=int, default=20)
a = ap.parse_args()

DEFAULTS = {"seed": 17, "vocab": 400, "doc_len": 20, "topic_weight": 0.1}
cfg = {**vars(a), **DEFAULTS}
if a.arm == "positive_control":
    cfg["topic_weight"] = 0.6
N_TRAIN, N_TEST = (1000, 1000) if a.scale == "smoke" else (30000, 30000)
t0 = time.time()

topic_rng = np.random.default_rng(12345)
background = topic_rng.dirichlet(np.ones(cfg["vocab"]))
topics = topic_rng.dirichlet(np.full(cfg["vocab"], 0.1), size=2)


def corpus(seed, n):
    """n documents; each word comes from the document's topic with prob topic_weight, else background."""
    r = np.random.default_rng(seed)
    y = r.integers(0, 2, n)
    k_topic = r.binomial(cfg["doc_len"], cfg["topic_weight"], n)
    X = np.zeros((n, cfg["vocab"]))
    for i in range(n):
        X[i] += r.multinomial(k_topic[i], topics[y[i]])
        X[i] += r.multinomial(cfg["doc_len"] - k_topic[i], background)
    return np.log1p(X), y


X_tr, y_tr = corpus(cfg["seed"], N_TRAIN)
eval_seed = cfg["seed"] + 500000 + a.eval_salt
if a.mutation == "swap_eval_seed":
    eval_seed = cfg["seed"] + 1000003
X_te, y_te = corpus(eval_seed, N_TEST)
print(f"train={len(y_tr)} test={len(y_te)} vocab={cfg['vocab']}")

rng = np.random.default_rng(cfg["seed"] + 7)
if a.mutation == "shuffle_targets":
    y_tr = rng.permutation(y_tr)
if a.mutation == "zero_inputs":
    X_tr, X_te = np.zeros_like(X_tr), np.zeros_like(X_te)

if a.arm == "trivial_control":
    pred = np.full(len(y_te), np.bincount(y_tr, minlength=2).argmax())
else:
    labels = rng.permutation(y_tr) if a.arm == "null_arm" else y_tr
    model = LogisticRegression(C=0.05, max_iter=1000, random_state=cfg["seed"]).fit(X_tr, labels)
    pred = model.predict(X_te)

metrics = {"test_accuracy": float((pred == y_te).mean())}
Path(a.out).mkdir(parents=True, exist_ok=True)
Path(a.out, "result.json").write_text(json.dumps({
    "metrics": metrics, "arm": a.arm, "mutation": a.mutation, "seed": a.seed, "n_train": N_TRAIN,
    "runtime_s": round(time.time() - t0, 2)}))
print(json.dumps(metrics))
