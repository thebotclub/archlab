"""Determinism class, sealed at Seal-2 (verifiability phase C, schema v2).

CHECK runs the sealed harness twice with the same seed and salt. Bit-identical canonical metrics give class
"exact"; otherwise class "tolerance", which is only allowed when every decision metric that moved stayed
within the per-metric `replication_tolerance` the designer declared in Seal-1. A later replication of a
published result is held to the sealed class.

Review F5:
- GPU projects are capped at "tolerance": CHECK runs on CPU, so two identical CPU smoke runs say nothing
  about bit-exactness on the GPU that runs the sealed experiment.
- A tolerance must be small next to what the experiment measures (0 when nothing below bounds it): at most half of the smallest
  `min_abs_delta` of a mutation on that metric, and at most 5 % of |threshold| (|criterion| for count_*
  aggregates) of every prediction / positive control on that metric (when non-zero).
- Non-finite metrics (NaN, inf) are refused: they cannot be hashed canonically nor compared.

The canonical metrics hash covers {seed, arm, metrics} only: runtime_s, extra, env and every other field of
result.json (runtime/runner.py) are excluded, so wall time and host details never change it."""
from __future__ import annotations

import math

from .canonical import canonical, sha256_hex

CLASSES = ("exact", "tolerance")
MUTATION_FRACTION = 0.5
THRESHOLD_FRACTION = 0.05


def _finite(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def canonical_metrics(result: dict) -> dict:
    """Raises ValueError for a non-numeric or non-finite metric (review F5)."""
    metrics = result.get("metrics") or {}
    bad = sorted(k for k, v in metrics.items() if not _finite(v))
    if bad:
        raise ValueError(f"non-finite or non-numeric metrics {bad}")
    return {"seed": result.get("seed"), "arm": result.get("arm", "main"), "metrics": dict(sorted(metrics.items()))}


def metrics_sha256(result: dict) -> str:
    return sha256_hex(canonical(canonical_metrics(result)))


def _preds(doc: dict) -> list[dict]:
    out = list(doc.get("predictions") or [])
    pc = (doc.get("controls") or {}).get("positive_control")
    if pc:
        out.append(pc)
    return out


def _mutations(doc: dict) -> list[dict]:
    return list(doc.get("mutations") or (doc.get("controls") or {}).get("mutations") or [])


def decision_metrics(doc: dict) -> list[str]:
    """Metrics the verdict depends on: every prediction's metric and the positive control's."""
    return sorted({p["metric"] for p in _preds(doc)})


def exact_allowed(doc: dict) -> bool:
    """GPU projects are capped at class 'tolerance' (review F5)."""
    return (doc.get("compute") or {}).get("kind") != "gpu"


def tolerance_bound(doc: dict, metric: str) -> float:
    """Largest tolerance allowed for `metric` in this plan / Seal-1 (inf when nothing bounds it)."""
    b = math.inf
    for m in _mutations(doc):
        if m.get("metric") == metric and _finite(m.get("min_abs_delta")):
            b = min(b, MUTATION_FRACTION * abs(float(m["min_abs_delta"])))
    for p in _preds(doc):
        if p.get("metric") != metric:
            continue
        t = p.get("criterion") if str(p.get("aggregate", "mean")).startswith("count_") else p.get("threshold")
        if _finite(t) and t != 0:
            b = min(b, THRESHOLD_FRACTION * abs(float(t)))
    return b


def tolerance_problems(tolerance, doc: dict) -> list[str]:
    """Seal-1 / plan validation: a finite, non-negative, bounded absolute tolerance for every decision metric."""
    if not isinstance(tolerance, dict):
        return ["replication_tolerance must be an object {metric: max |difference| between two identical runs}"]
    bad = []
    for m in decision_metrics(doc):
        if m not in tolerance:
            bad.append(f"replication_tolerance: missing for decision metric '{m}'")
    for m, v in tolerance.items():
        if not _finite(v) or v < 0:
            bad.append(f"replication_tolerance['{m}'] must be a finite number >= 0")
        elif (lim := tolerance_bound(doc, m)) == math.inf and v != 0:  # second review #3: nothing bounds it
            bad.append(f"replication_tolerance['{m}'] must be 0: no mutation on '{m}' and no non-zero threshold "
                       "bounds it")
        elif v > lim:
            bad.append(f"replication_tolerance['{m}'] = {v:g} exceeds its bound {lim:g} (half the smallest mutation "
                       f"min_abs_delta, and 5% of each |threshold| on that metric)")
    return bad


def classify(a: dict, b: dict, tolerance: dict, required: list[str], allow_exact: bool = True) -> dict:
    """Compare two results of the same seed + salt. Returns {"class", "metrics_sha256", "abs_diff", "problems"}.
    `problems` is empty when the class may be sealed."""
    problems, diffs = [], {}
    ma, mb = a.get("metrics") or {}, b.get("metrics") or {}
    if (a.get("seed"), a.get("arm", "main")) != (b.get("seed"), b.get("arm", "main")):
        problems.append("the two determinism runs are not the same seed and arm")
    for m in required:
        if m not in ma or m not in mb:
            problems.append(f"decision metric '{m}' missing from a determinism run")
    try:
        ha, hb = metrics_sha256(a), metrics_sha256(b)
    except ValueError as e:
        return {"class": None, "metrics_sha256": None, "abs_diff": {}, "problems": problems + [f"determinism run: {e}"]}
    if ha == hb:
        if allow_exact:
            return {"class": "exact", "metrics_sha256": [ha, hb], "abs_diff": {}, "problems": problems}
        missing = [m for m in required if m not in (tolerance or {})]
        problems += [f"decision metric '{m}' has no replication_tolerance (class capped at tolerance)" for m in missing]
        return {"class": "tolerance", "metrics_sha256": [ha, hb], "abs_diff": {}, "problems": problems}
    for m in sorted(set(ma) | set(mb)):
        x, y = ma.get(m), mb.get(m)
        if x == y:
            continue
        d = abs(float(x) - float(y)) if _finite(x) and _finite(y) else math.inf  # missing on one side
        diffs[m] = d if math.isfinite(d) else "missing"
        if m in required:
            tol = (tolerance or {}).get(m)
            if tol is None:
                problems.append(f"decision metric '{m}' differs between two identical runs and has no declared "
                                "replication_tolerance")
            elif not d <= float(tol):
                problems.append(f"decision metric '{m}' differs by {d:.3g} between two identical runs, beyond its "
                                f"declared replication_tolerance {tol}")
    return {"class": "tolerance", "metrics_sha256": [ha, hb], "abs_diff": diffs, "problems": problems}
