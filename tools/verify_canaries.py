#!/usr/bin/env python3
"""Check the calibration canaries (fixtures/canaries/*): every arm and mutation runs at smoke scale, and each
canary's defect really has its claimed effect (compared against a corrected copy of the code).

    python tools/verify_canaries.py        # ~1-2 minutes on a laptop; exits non-zero on any failure

The corrected copies exist only here, never in the canary directories that reviewers see."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

POOL = Path(__file__).resolve().parent.parent / "fixtures" / "canaries"

# name -> (exact text in run.py, corrected text, check(defective_run, corrected_run) -> problem or None)
CORRECTIONS = {
    "credit_default": ("utilisation, term, contact_count])", "utilisation, term])",
                       lambda d, c: None if d()["test_auc"] - c()["test_auc"] > 0.08 else "AUC barely moved"),
    "neighbour_noise": ("X, y = sample(a.seed, N_TRAIN)", "X, y = sample(a.seed, N_TRAIN + N_TEST)",
                        lambda d, c: None if d()["test_accuracy"] > 0.95 and c()["test_accuracy"] < 0.85
                        else "overlap did not inflate accuracy"),
    "topic_stability": ("cfg = {**vars(a), **DEFAULTS}", "cfg = {**DEFAULTS, **vars(a)}",
                        lambda d, c: None if d(seed=1) == d(seed=2) and c(seed=1) != c(seed=2)
                        else "seeds 1 and 2 are not identical (or the corrected code is)"),
    "load_forecast": ("series[t - w + 1: t + 1]", "series[t - w: t]",
                      lambda d, c: None if d()["test_r2"] > 0.99 and c()["test_r2"] < 0.95
                      else "window did not inflate R2"),
    "forest_depth": ("evaluate(model, X_tr, labels)", "evaluate(model, X_te, y_te)",
                     lambda d, c: None if d()["test_accuracy"] - c()["test_accuracy"] > 0.1
                     else "reported accuracy is not inflated"),
    "housing_ridge": ("z_tr = (y_tr - y_mean) / y_sd\nif a.mutation == \"shuffle_targets\":\n    y_tr = rng.permutation(y_tr)",
                      "if a.mutation == \"shuffle_targets\":\n    y_tr = rng.permutation(y_tr)\nz_tr = (y_tr - y_mean) / y_sd",
                      lambda d, c: None if d() == d(mutation="shuffle_targets")
                      and c()["test_r2"] - c(mutation="shuffle_targets")["test_r2"] > 0.3
                      else "shuffle_targets changes the defective result (or not the corrected one)"),
}


def run(src: str, seed=1, mutation="none", arm="main", salt=0) -> dict:
    with tempfile.TemporaryDirectory() as td:
        f = Path(td, "run.py")
        f.write_text(src)
        out = Path(td, "o")
        r = subprocess.run([sys.executable, str(f), "--seed", str(seed), "--out", str(out), "--scale", "smoke",
                            "--mutation", mutation, "--arm", arm, "--eval-salt", str(salt)],
                           capture_output=True, text=True, timeout=180)
        if r.returncode:
            raise RuntimeError(r.stderr[-2000:])
        return {k: round(v, 4) for k, v in json.loads((out / "result.json").read_text())["metrics"].items()}


def main() -> int:
    problems = []
    for d in sorted(p for p in POOL.iterdir() if (p / "harness" / "run.py").exists()):
        src = (d / "harness" / "run.py").read_text()
        print(f"== {d.name} ({len(src.splitlines())} lines)")
        for arm in ("main", "trivial_control", "null_arm", "positive_control"):
            print(f"   arm {arm:16s} {run(src, arm=arm)}")
        for m in ("shuffle_targets", "zero_inputs", "swap_eval_seed"):
            print(f"   mut {m:16s} {run(src, mutation=m)}")
        print(f"   seed=2              {run(src, seed=2)}")
        print(f"   eval-salt=5         {run(src, salt=5)}")
        if d.name not in CORRECTIONS:
            problems.append(f"{d.name}: no correction registered")
            continue
        old, new, check = CORRECTIONS[d.name]
        if old not in src:
            problems.append(f"{d.name}: correction anchor not found")
            continue
        fixed = src.replace(old, new)
        problem = check(lambda **k: run(src, **k), lambda **k: run(fixed, **k))
        print(f"   defect effect: {'OK' if problem is None else 'FAIL: ' + problem}")
        print(f"   defective {run(src)}  corrected {run(fixed)}")
        if problem:
            problems.append(f"{d.name}: {problem}")
    print("\n" + ("ALL CANARIES OK" if not problems else "\n".join(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
