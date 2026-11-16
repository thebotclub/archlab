"""The decision script is GENERATED from the sealed predictions, not written by an agent (review H3).
It is a self-contained Python file: hashed into Seal-1, run unchanged at DECIDE.
2026-11-11 (review H5): predictions are evaluated on the `main` arm only; a sealed positive control
(required for null / upper-bound claims) is evaluated on its own arm, and if the instrument cannot reach
the predicted regime the verdict is INSTRUMENT_SUSPECT, whatever the predictions say."""
import json

from sealkit.schema import weak_aggregate

ALLOWED_AGG = {"mean", "median", "min", "max", "count_ge", "count_le", "count_gt", "count_lt"}
ALLOWED_OPS = {"<", "<=", ">", ">=", "==", "!="}

TEMPLATE = r'''#!/usr/bin/env python3
"""ArchLab sealed decision script (generated). Inputs: <results_dir> <attempts.json>.
Prints one JSON object. The verdict is mechanical: every prediction must hold for SUPPORTED, and a sealed
positive control (if any) must reach its threshold or the instrument is suspect."""
import json, pathlib, statistics, sys

PREDICTIONS = json.loads(__PREDICTIONS__)
POSITIVE_CONTROL = json.loads(__POSITIVE__)
MIN_VALID_SEEDS = __MIN_VALID__
MIN_VALID_POSITIVE = __MIN_VALID_POS__

def agg(kind, vals, criterion):
    if kind == "mean": return statistics.fmean(vals)
    if kind == "median": return statistics.median(vals)
    if kind == "min": return min(vals)
    if kind == "max": return max(vals)
    c = criterion
    return {"count_ge": sum(v >= c for v in vals), "count_le": sum(v <= c for v in vals),
            "count_gt": sum(v > c for v in vals), "count_lt": sum(v < c for v in vals)}[kind]

def holds(x, op, t):
    return {"<": x < t, "<=": x <= t, ">": x > t, ">=": x >= t, "==": x == t, "!=": x != t}[op]

res = [json.loads(p.read_text()) for p in sorted(pathlib.Path(sys.argv[1]).glob("*/result.json"))]
attempts = json.load(open(sys.argv[2]))
def valid_for(arm):
    return [r for r in res if r.get("arm", "main") == arm and r.get("status", "ok") == "ok" and isinstance(r.get("metrics"), dict)]
valid = valid_for("main")
out = {"n_results": len(res), "n_valid": len(valid), "n_attempts": len(attempts),
       "min_valid_seeds": MIN_VALID_SEEDS, "predictions": [], "positive_control": None}
def finish(verdict, reason=None):
    out["verdict"] = verdict
    if reason: out["reason"] = reason
    print(json.dumps(out)); sys.exit(0)
if POSITIVE_CONTROL:
    pv = valid_for("positive_control")
    pc = POSITIVE_CONTROL
    vals = [float(r["metrics"][pc["metric"]]) for r in pv if pc["metric"] in r["metrics"]]
    rec = {"metric": pc["metric"], "aggregate": pc.get("aggregate", "mean"), "criterion": pc.get("criterion"),
           "op": pc["op"], "threshold": pc["threshold"], "per_seed": vals, "n_valid": len(vals),
           "min_valid": MIN_VALID_POSITIVE}
    out["positive_control"] = rec
    if len(vals) < MIN_VALID_POSITIVE:
        finish("INSTRUMENT_SUSPECT", f"positive control: only {len(vals)} valid seeds; sealed minimum is {MIN_VALID_POSITIVE}")
    rec["value"] = agg(rec["aggregate"], vals, rec["criterion"])
    rec["holds"] = holds(rec["value"], pc["op"], pc["threshold"])
    if not rec["holds"]:
        finish("INSTRUMENT_SUSPECT", "positive control did not reach the predicted regime: the instrument "
               "could not have shown the effect, so a null result is not evidence")
if len(valid) < MIN_VALID_SEEDS:
    finish("INCONCLUSIVE", f"only {len(valid)} valid seeds; sealed minimum is {MIN_VALID_SEEDS}")
all_hold = True
for p in PREDICTIONS:
    vals = [float(r["metrics"][p["metric"]]) for r in valid if p["metric"] in r["metrics"]]
    if len(vals) < MIN_VALID_SEEDS:
        finish("INSTRUMENT_SUSPECT", f"metric {p['metric']} missing from results")
    value = agg(p["aggregate"], vals, p.get("criterion"))
    ok = holds(value, p["op"], p["threshold"])
    all_hold &= ok
    out["predictions"].append({"id": p["id"], "metric": p["metric"], "aggregate": p["aggregate"],
                               "criterion": p.get("criterion"), "op": p["op"], "threshold": p["threshold"],
                               "value": value, "per_seed": vals, "holds": ok})
finish("SUPPORTED" if all_hold else "REFUTED")
'''


def _check_one(p: dict, where: str) -> None:
    agg = p.get("aggregate", "mean")
    if agg not in ALLOWED_AGG:
        raise ValueError(f"{where}: aggregate {agg!r} not allowed")
    if p.get("op") not in ALLOWED_OPS:
        raise ValueError(f"{where}: op {p.get('op')!r} not allowed")
    if agg.startswith("count_") and not isinstance(p.get("criterion"), (int, float)):
        raise ValueError(f"{where}: count aggregates need a numeric criterion")
    if not isinstance(p.get("threshold"), (int, float)) or isinstance(p.get("threshold"), bool):
        raise ValueError(f"{where}: threshold must be a number")


def validate_predictions(preds: list[dict]) -> list[dict]:
    clean = []
    for p in preds:
        _check_one(p, str(p.get("id")))
        weak = weak_aggregate({"aggregate": p.get("aggregate", "mean"), "op": p["op"]})
        if weak:
            raise ValueError(f"{p.get('id')}: {weak}")
        clean.append({"id": str(p["id"]), "metric": str(p["metric"]), "aggregate": p.get("aggregate", "mean"),
                      "criterion": p.get("criterion"), "op": p["op"], "threshold": p["threshold"],
                      "statement": str(p.get("statement", ""))})
    if not clean:
        raise ValueError("at least one prediction")
    return clean


def validate_positive_control(pc: dict | None) -> dict | None:
    if not pc:
        return None
    _check_one(pc, "positive_control")
    n = int(pc.get("n_seeds", 2))
    if not 2 <= n <= 4:
        raise ValueError("positive_control.n_seeds must be 2..4")
    return {"metric": str(pc["metric"]), "aggregate": pc.get("aggregate", "mean"), "criterion": pc.get("criterion"),
            "op": pc["op"], "threshold": pc["threshold"], "n_seeds": n, "expect": str(pc.get("expect", "")),
            "description": str(pc.get("description", ""))}


def render(preds: list[dict], min_valid: int, positive: dict | None = None) -> bytes:
    core = [{k: p[k] for k in ("id", "metric", "aggregate", "criterion", "op", "threshold")} for p in preds]
    pos = None if not positive else {k: positive[k] for k in ("metric", "aggregate", "criterion", "op", "threshold")}
    src = (TEMPLATE.replace("__PREDICTIONS__", repr(json.dumps(core, sort_keys=True)))
           .replace("__POSITIVE__", repr(json.dumps(pos, sort_keys=True)))
           .replace("__MIN_VALID_POS__", str(int(positive["n_seeds"]) if positive else 0))
           .replace("__MIN_VALID__", str(int(min_valid))))
    return src.encode()
