"""Seal-1 / Seal-2 documents (review B2 two-stage seal, H6 controls in the seal).

Seal-1 (after DESIGN, before BUILD): predictions, gates, seed block (per arm), controls with machine-
checkable expectations, positive control for null/upper-bound claims, decision script hash, hidden
eval salt hash. Seal-2 (after BUILD + controls, before RUN): harness tree, image digest, control outputs,
mechanical mutation-check results. The broker refuses jobs that don't name Seal-2's tree + image.

2026-11-11 architecture review: H5 (controls are checked, positive control required for claims whose
SUPPORTED outcome is "nothing happens"), M7 (pre-registration floors).

Schema versions (a seal is validated and verified under the version it was created with; never rewritten):
  1 (absent)  hidden eval salt drawn by the core at Seal-1; Seal-1 carries its sha256.
  2           verifiability phase C: Seal-1 carries no salt hash but the beacon rule (`eval_salt_rule`) and a
              per-metric `replication_tolerance`; Seal-2 carries the sealed determinism class; the salt is
              derived after Seal-2 from a drand round (sealkit.beacon) and committed as the `beacon` stage."""
import math
import re

from . import beacon, determinism, rekor

class SealError(ValueError):
    pass

SCHEMA_VERSIONS = (1, 2)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
GIT_TREE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
IMAGE = re.compile(r"^[\w.\-/:]+@sha256:[0-9a-f]{64}$")
OPS = {"<", "<=", ">", ">=", "==", "!="}
VERDICTS = {"SUPPORTED", "REFUTED", "INCONCLUSIVE", "INSTRUMENT_SUSPECT"}
AGGS = {"mean", "median", "min", "max", "count_ge", "count_le", "count_gt", "count_lt"}


def _req(d, key, typ, where):
    if key not in d:
        raise SealError(f"{where}: missing '{key}'")
    if not isinstance(d[key], typ) or isinstance(d[key], bool) and typ in ((int, float), int, float):
        raise SealError(f"{where}: '{key}' must be {typ}")
    return d[key]

def _hex(v, where):
    if not isinstance(v, str) or not HEX64.match(v):
        raise SealError(f"{where}: not a sha256 hex digest")


def holds(x: float, op: str, t: float) -> bool:
    return {"<": x < t, "<=": x <= t, ">": x > t, ">=": x >= t, "==": x == t, "!=": x != t}[op]


def is_null_claim(p: dict) -> bool:
    """True when SUPPORTED means 'the effect does not appear' (an upper bound / null result). Such a
    verdict is only evidence if the instrument could have shown the effect: a positive control must
    reach the predicted regime (review H5)."""
    agg, op = p.get("aggregate", "mean"), p["op"]
    if op == "!=":
        return True
    if agg in ("mean", "median", "max", "min"):
        return op in ("<", "<=")
    if agg in ("count_ge", "count_gt"):  # "few seeds reach X"
        return op in ("<", "<=", "==")
    if agg in ("count_le", "count_lt"):  # "many seeds stay below X"
        return op in (">", ">=", "==")
    return True


def weak_aggregate(p: dict) -> str | None:
    """M7: refuse aggregates whose direction makes the prediction trivially easy to satisfy."""
    agg, op = p.get("aggregate", "mean"), p["op"]
    if agg == "max" and op in (">", ">="):
        return "max >= t is satisfied by a single lucky seed; use count_ge or mean"
    if agg == "min" and op in ("<", "<="):
        return "min <= t is satisfied by a single unlucky seed; use count_le or mean"
    return None


def _check(c: dict, where: str) -> dict:
    _req(c, "metric", str, where)
    if _req(c, "op", str, where) not in OPS:
        raise SealError(f"{where}: bad op")
    _req(c, "threshold", (int, float), where)
    return c


def schema_version(d: dict) -> int:
    """Strict (review F3): absent = 1 (seals made before versioning); otherwise a plain int in
    SCHEMA_VERSIONS. 0, negatives, floats (1.0), bools (True == 1) and strings are refused."""
    if "schema_version" not in d:
        return 1
    v = d["schema_version"]
    if type(v) is not int or v not in SCHEMA_VERSIONS:
        raise SealError(f"unknown schema_version {v!r}")
    return v


def validate_seal1(d: dict) -> dict:
    w = "seal-1"
    if d.get("kind") != "seal-1":
        raise SealError("kind must be seal-1")
    for k in ("project_id", "family_id", "claim"):
        _req(d, k, str, w)
    preds = _req(d, "predictions", list, w)
    if not preds:
        raise SealError("seal-1: at least one prediction")
    ids = set()
    for i, p in enumerate(preds):
        pw = f"{w}.predictions[{i}]"
        ids.add(_req(p, "id", str, pw))
        _req(p, "metric", str, pw)
        if _req(p, "op", str, pw) not in OPS:
            raise SealError(f"{pw}: bad op")
        if p.get("aggregate", "mean") not in AGGS:
            raise SealError(f"{pw}: bad aggregate")
        _req(p, "threshold", (int, float), pw)
        weak = weak_aggregate(p)
        if weak:
            raise SealError(f"{pw}: {weak}")
    if len(ids) != len(preds):
        raise SealError("seal-1: duplicate prediction ids")
    seeds = _req(d, "seeds", dict, w)
    lo, hi = _req(seeds, "start", int, w + ".seeds"), _req(seeds, "end", int, w + ".seeds")
    if not 0 <= lo < hi:
        raise SealError("seal-1: seeds need 0 <= start < end")
    arms = _req(d, "arm_seeds", dict, w)
    main = _req(arms, "main", dict, w + ".arm_seeds")
    covered = []
    for arm, r in arms.items():
        a, b = _req(r, "start", int, f"{w}.arm_seeds.{arm}"), _req(r, "end", int, f"{w}.arm_seeds.{arm}")
        if not lo <= a < b <= hi:
            raise SealError(f"seal-1: arm {arm} seeds outside the sealed block")
        covered += list(range(a, b))
    if sorted(covered) != list(range(lo, hi)):
        raise SealError("seal-1: arm seed ranges must partition the sealed block")
    n_main = main["end"] - main["start"]
    mv = _req(d, "min_valid_seeds", int, w)
    if not math.ceil(0.75 * n_main) <= mv <= n_main:  # M7 floor
        raise SealError(f"seal-1: min_valid_seeds must be in [ceil(0.75*{n_main}), {n_main}]")
    ctl = _req(d, "controls", dict, w)
    for k in ("trivial_control", "null_arm"):  # H6/H5: declared by designer, checked mechanically
        c = _req(ctl, k, dict, w + ".controls")
        _req(c, "expect", str, f"{w}.controls.{k}")
        checks = _req(c, "checks", list, f"{w}.controls.{k}")
        if not checks:
            raise SealError(f"seal-1: controls.{k} needs at least one machine-checkable check")
        for j, ch in enumerate(checks):
            _check(ch, f"{w}.controls.{k}.checks[{j}]")
    pc = ctl.get("positive_control")
    if any(is_null_claim(p) for p in preds):
        if not isinstance(pc, dict):
            raise SealError("seal-1: a null / upper-bound prediction needs a positive control that must reach "
                            "the predicted regime (otherwise a broken instrument would SUPPORT it)")
        pw = f"{w}.controls.positive_control"
        _check(pc, pw)
        if pc.get("aggregate", "mean") not in AGGS or (pc.get("aggregate", "mean").startswith("count_")
                                                         and not isinstance(pc.get("criterion"), (int, float))):
            raise SealError(f"{pw}: bad aggregate/criterion")
        if "positive_control" not in arms:
            raise SealError("seal-1: positive control needs its own seeds in arm_seeds")
    muts = _req(ctl, "mutations", list, w + ".controls")
    if not muts:
        raise SealError("seal-1: at least one mutation check")
    for i, m in enumerate(muts):
        mw = f"{w}.controls.mutations[{i}]"
        _req(m, "name", str, mw)
        _req(m, "metric", str, mw)
        if _req(m, "min_abs_delta", (int, float), mw) <= 0:
            raise SealError(f"{mw}: min_abs_delta must be > 0")
    dec = _req(d, "decision", dict, w)
    _req(dec, "path", str, w + ".decision")
    _hex(_req(dec, "sha256", str, w + ".decision"), w + ".decision.sha256")
    if schema_version(d) == 1:
        _hex(_req(d, "hidden_eval_salt_sha256", str, w), w + ".hidden_eval_salt_sha256")
    else:
        if "hidden_eval_salt_sha256" in d:
            raise SealError("seal-1 v2: the eval salt comes from the public beacon after Seal-2; no salt hash here")
        probs = beacon.rule_problems(d.get("eval_salt_rule"))
        probs += determinism.tolerance_problems(d.get("replication_tolerance"), d)
        log = d.get("rekor_log")
        if not (isinstance(log, dict) and log.get("log") == rekor.REKOR_URL
                and isinstance(log.get("operator_key_sha256"), str) and HEX64.match(log["operator_key_sha256"])):
            probs.append("rekor_log must name Rekor and the sha256 of the operator key that logs both seals")
        if (d.get("compute") or {}).get("kind") not in ("cpu", "gpu"):
            probs.append("compute.kind must be cpu|gpu (it decides whether class 'exact' may be sealed)")
        if probs:
            raise SealError("seal-1: " + "; ".join(probs))
    if d.get("visibility") not in ("private", "public"):
        raise SealError("seal-1: visibility must be private|public")
    _req(d, "max_attempts_per_seed", int, w)
    return d


def control_failures(seal1: dict, control_outputs: dict) -> list[str]:
    """Evaluate the sealed trivial/null control checks on smoke outputs. Empty list = all hold."""
    bad = []
    for k in ("trivial_control", "null_arm"):
        out = control_outputs.get(k) or {}
        for ch in seal1["controls"][k].get("checks", []):
            v = out.get(ch["metric"])
            if not isinstance(v, (int, float)):
                bad.append(f"{k}: metric {ch['metric']} missing")
            elif not holds(float(v), ch["op"], float(ch["threshold"])):
                bad.append(f"{k}: {ch['metric']}={v:.4g} fails sealed check {ch['op']} {ch['threshold']}")
    return bad


def validate_seal2(d: dict, seal1: dict, seal1_commitment: str) -> dict:
    w = "seal-2"
    if d.get("kind") != "seal-2":
        raise SealError("kind must be seal-2")
    if d.get("project_id") != seal1["project_id"]:
        raise SealError("seal-2: project mismatch")
    if d.get("seal1_commitment") != seal1_commitment:
        raise SealError("seal-2: does not chain to seal-1")
    if not GIT_TREE.match(_req(d, "harness_tree", str, w)):
        raise SealError("seal-2: harness_tree must be a git tree hash")
    if not IMAGE.match(_req(d, "image_digest", str, w)):
        raise SealError("seal-2: image_digest must be pinned name@sha256:...")
    data = _req(d, "harness_sha256", dict, w)
    if not data:
        raise SealError("seal-2: harness archive must be hashed")
    for k, v in data.items():
        _hex(v, f"{w}.harness_sha256[{k}]")
    outs = _req(d, "control_outputs", dict, w)
    for k in ("trivial_control", "null_arm"):
        if k not in outs:
            raise SealError(f"seal-2: missing control output {k}")
    bad = control_failures(seal1, outs)
    if bad:
        raise SealError("seal-2: sealed control checks failed: " + "; ".join(bad))
    # H6 mechanical mutation check: every sealed mutation must have moved the metric past its threshold.
    got = {m["name"]: m for m in _req(d, "mutation_results", list, w)}
    for m in seal1["controls"]["mutations"]:
        r = got.get(m["name"])
        if r is None:
            raise SealError(f"seal-2: mutation '{m['name']}' not run")
        delta = abs(r["mutated"] - r["baseline"])
        if delta < m["min_abs_delta"]:
            raise SealError(f"seal-2: mutation '{m['name']}' moved metric {delta:.4g} < {m['min_abs_delta']} "
                            "(harness is insensitive; refusing to seal)")
    if schema_version(d) != schema_version(seal1):
        raise SealError("seal-2: schema_version differs from seal-1")
    if schema_version(d) >= 2:
        _check_determinism(_req(d, "determinism", dict, w), seal1)
        rnd = d.get("beacon_round")  # review F1: the salt's round is fixed inside the committed document
        if type(rnd) is not int or rnd < 1:
            raise SealError("seal-2 v2: beacon_round (the drand round that will decide the eval salt) missing")
    return d


def _check_determinism(det: dict, seal1: dict) -> None:
    """v2: the sealed determinism class must be what the two recorded runs actually show."""
    w = "seal-2.determinism"
    a, b = _req(det, "a", dict, w), _req(det, "b", dict, w)
    got = determinism.classify(a, b, seal1["replication_tolerance"], determinism.decision_metrics(seal1),
                              allow_exact=determinism.exact_allowed(seal1))
    if got["problems"]:
        raise SealError(f"{w}: " + "; ".join(got["problems"]))
    if det.get("class") not in determinism.CLASSES or det["class"] != got["class"]:
        raise SealError(f"{w}: class {det.get('class')!r} but the recorded runs show {got['class']!r}")
    if det.get("metrics_sha256") != got["metrics_sha256"]:
        raise SealError(f"{w}: metrics hashes do not recompute")


def arm_for_seed(seal1: dict, seed: int) -> str | None:
    for arm, r in seal1.get("arm_seeds", {"main": seal1["seeds"]}).items():
        if r["start"] <= seed < r["end"]:
            return arm
    return None
