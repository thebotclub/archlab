"""The project pipeline as one durable DBOS workflow per project:
FRAME -> SCOUT -> DESIGN -> GATE -> SEAL-1 -> BUILD -> CHECK -> SEAL-2 -> RUN -> DECIDE -> ATTACK -> REPORT.
Every stage is a DBOS step (state in Postgres), so a pod restart resumes where it stopped.

2026-11-11 architecture review fixes in this file:
C1  results hashed into the launch log at outcome time; DECIDE reads content-addressed results and checks
    them against those hashes; `decision` and `final` commitments go to the ledger (studio.integrity).
H1  seals re-verified (salt+doc -> commitment == ledger) before deciding.
H2  CPU runs use Seal-2's image; the image actually used is recorded and must match.
H3  the builder gets a structured spec only, and plans whose builder-visible text contains a threshold
    are rejected before sealing.
H4  reviewer calibration uses a rotating, comment-stripped canary graded by file+line (studio.calibration).
H5  controls are machine-checked; null claims need a positive-control arm checked by the decision script.
H6  family duplicates are checked at FRAME; reports list the family; every project gets a final commitment.
H7  launches are idempotent; outcomes are recorded from the DB (the sweep may settle runs too); a cleanup
    step ends leases and jobs whenever the workflow exits.
M5  a real hidden evaluation salt, given only to full-scale RUN jobs. Since archlab-wf-8 (schema v2,
    verifiability phase C) nobody draws it: it is derived from the Seal-2 commitment and the first drand
    round after Seal-2's RFC 3161 time + 60 s (sealkit.beacon), and committed as the `beacon` stage.
    CHECK also runs one seed + salt twice and Seal-2 seals the determinism class (sealkit.determinism).
M6  code review is blind (no predictions/results); CONTESTED is a sealed qualifier that blocks publishing.
M7  pre-seal plan review; seed floors; weak aggregates refused.
"""
import hashlib
import json
import math
import re
import tempfile
import time
from pathlib import Path

from dbos import DBOS, SetWorkflowID

from sealkit import beacon, determinism, rekor
from sealkit.canonical import canonical
from sealkit.decide import run_decision
from sealkit.gate import check_launch
from sealkit.schema import SealError, arm_for_seed, control_failures, is_null_claim, validate_seal1, validate_seal2

from . import (alerts, attachments, calibration, compute, db, decision_template, gittree, integrity, k8s, ledger_push, llm,
               llmkeys, objstore, roles)
from .config import S

ROOT = Path(__file__).resolve().parent.parent
STAGES = ["FRAME", "SCOUT", "DESIGN", "GATE", "SEAL-1", "BUILD", "CHECK", "SEAL-2", "RUN", "DECIDE", "ATTACK", "REPORT"]
MUTATIONS = {"shuffle_targets", "zero_inputs", "swap_eval_seed"}
BUILDER_RESERVE_USD = 15.0
# L7: projects run on a database-backed DBOS queue (bounded concurrency, ready for more than one
# executor); registered in main.launch_dbos() after DBOS.launch().
PROJECTS_QUEUE = "archlab-projects"
PROJECTS_CONCURRENCY = 4


class Stop(Exception):
    def __init__(self, verdict: str, reason: str):
        super().__init__(verdict, reason)
        self.verdict, self.reason = verdict, reason

    def __reduce__(self):  # DBOS pickles step exceptions; keep both fields across replay
        return (Stop, (self.verdict, self.reason))


def wid(project_id: str) -> str:
    return f"project-{project_id}"


def start(project_id: str) -> None:
    with SetWorkflowID(wid(project_id)):
        DBOS.enqueue_workflow(PROJECTS_QUEUE, project_workflow, project_id)


def send_gate(project_id: str, decision: str, actor: str, note: str = "", rnd: int | None = None) -> None:
    """`rnd`: the design round the decision is about; the workflow ignores a decision for another round."""
    msg = {"decision": decision, "actor": actor, "note": note}
    if rnd is not None:
        msg["round"] = int(rnd)
    DBOS.send(wid(project_id), msg, topic="gate")


def send_resume(project_id: str, actor: str) -> None:
    DBOS.send(wid(project_id), {"actor": actor}, topic="resume")


# ------------------------------------------------------------------ helpers
def _stage(pid: str, stage: str, msg: str | None = None) -> None:
    db.set_project(pid, stage=stage, status="running")
    db.event(pid, "info", msg or f"{stage} started", stage=stage)


def _art_json(pid: str, name: str, obj) -> dict:
    return objstore.save_artefact(pid, name, json.dumps(obj, indent=2, sort_keys=True, default=str).encode(), "application/json")


def _load_json(pid: str, name: str):
    b = objstore.load_artefact(pid, name)
    return json.loads(b) if b is not None else None


def _replayed(pid: str, name: str):
    """Review 2 N-H3: a DBOS step that crashed after saving its output artefact is re-executed on
    recovery. Model calls are not deterministic and artefacts are immutable by name, so every
    model-calling step first returns the output it already saved (no second call, no double billing)."""
    return _load_json(pid, name)


_seal_doc = integrity.seal_doc
_clean = integrity.clean


def _replay_context(campaign: str) -> dict:
    d = ROOT / "fixtures" / "replay" / campaign
    return json.loads((d / "replay.json").read_text())


# ------------------------------------------------------------------ H3: builder must not see thresholds
_WORDS = {"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
          "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
          "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40,
          "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90, "hundred": 100}


def _numbers_at(text: str) -> list[tuple[float, bool, str]]:
    """(value, is_percent, surrounding snippet) for every number in `text`."""
    out = []
    t = text.lower()

    def ctx(m):
        return t[max(0, m.start() - 50):m.end() + 50].replace("\n", " ")
    for m in re.finditer(r"(?<![\w.])(\d+(?:\.\d+)?|\.\d+)(?:e(-?\d+))?(?:\s*/\s*(\d+))?\s*(%|percent|per cent|pct)?", t):
        v = float(m.group(1)) * (10 ** int(m.group(2)) if m.group(2) else 1)
        if m.group(3) and float(m.group(3)) != 0:
            v = v / float(m.group(3))
        out.append((v, bool(m.group(4)), ctx(m)))
    alt = "|".join(sorted(_WORDS, key=len, reverse=True))
    for m in re.finditer(r"\b((?:" + alt + r")(?:[- ](?:" + alt + r"))?)\b\s*(percent|per cent|%)?", t):
        parts = re.split(r"[- ]", m.group(1))
        v = sum(_WORDS[w] for w in parts if w in _WORDS)
        out.append((float(v), bool(m.group(2)), ctx(m)))
    return out


def numbers_in(text: str) -> list[tuple[float, bool]]:
    """Every number in `text` as (value, is_percent): digits (0.8, .80, 0.800, 80.0%, 1e-3, 3/4) and
    English number words up to one hundred ("eighty percent", "ninety-five per cent")."""
    return [(v, pct) for v, pct, _ in _numbers_at(text)]


def threshold_leaks(plan: dict) -> list[str]:
    """Threshold/criterion values that appear, in ANY numeric form, in builder-visible text. Small integers
    used as counts (<= the number of seeds) are ignored: they occur everywhere and reveal nothing."""
    values = []
    for p in plan.get("predictions", []):
        values += [("prediction " + p["id"], p.get("threshold"), p.get("aggregate", "mean")),
                   ("prediction " + p["id"] + " criterion", p.get("criterion"), "criterion")]
    pc = (plan.get("controls") or {}).get("positive_control") or {}
    values += [("positive control", pc.get("threshold"), pc.get("aggregate", "mean")),
               ("positive control criterion", pc.get("criterion"), "criterion")]
    nums = _numbers_at(_builder_text(plan))
    n_seeds = int(plan.get("n_seeds") or 12)
    hits = []
    for label, v, agg in values:
        if v is None or isinstance(v, bool) or not isinstance(v, (int, float)):
            continue
        v = float(v)
        if agg.startswith("count_") and v == int(v) and v <= max(n_seeds, 16):
            continue
        if v in (0.0, 1.0):
            continue
        for x, pct, where in nums:
            if abs(x - v) <= 1e-9 * max(1, abs(v)) or (pct and abs(x / 100 - v) <= 1e-9):
                hits.append(f"{label} value {v:g} (found in: ...{where}...)")
                break
    return hits


def _builder_spec(plan: dict) -> dict:
    """The ONLY plan fields the builder sees: no summary/claim, no predictions, no control expectations,
    no thresholds (review H3)."""
    pc = (plan.get("controls") or {}).get("positive_control")
    spec = {"arms": plan.get("arms", []), "metrics": plan.get("metrics", {}),
            "mutations": [{"name": m["name"], "metric": m["metric"]} for m in plan.get("mutations", [])],
            "compute": {"kind": plan["compute"]["kind"]}, "harness_spec": plan.get("harness_spec", "")}
    if pc:
        spec["positive_control"] = {"arm": "positive_control", "description": pc.get("description", "")}
    return spec


def _builder_text(plan: dict) -> str:
    return json.dumps(_builder_spec(plan), ensure_ascii=False)


# names of the offline datasets baked into the CPU runtime image (runtime/fetch_data.py); the GPU image lacks them
OFFLINE_DATA_RE = r"\b(?:fashion[-_ ]?|k)?mnist\b|/opt/archlab/data"


def _validate_plan(plan: dict) -> dict:
    plan["predictions"] = decision_template.validate_predictions(plan.get("predictions") or [])
    n = int(plan.get("n_seeds", 0))
    if not 3 <= n <= 12:
        raise ValueError("n_seeds must be 3..12")
    mv = int(plan.get("min_valid_seeds", n))
    if not math.ceil(0.75 * n) <= mv <= n:
        raise ValueError(f"min_valid_seeds must be between ceil(0.75*n_seeds)={math.ceil(0.75 * n)} and n_seeds")
    plan["n_seeds"], plan["min_valid_seeds"], plan["max_attempts_per_seed"] = n, mv, 2
    if (plan.get("compute") or {}).get("kind") == "gpu" and re.search(
            OFFLINE_DATA_RE, json.dumps({k: plan.get(k) for k in ("harness_spec", "metrics", "arms", "controls")}), re.I):
        raise ValueError("the offline datasets (MNIST, Fashion-MNIST, KMNIST) exist only on cpu compute; "
                         "use compute.kind \"cpu\" or generate the data in the harness")
    c = plan.get("controls") or {}
    for k in ("trivial_control", "null_arm"):
        if not isinstance(c.get(k), dict) or not c[k].get("expect"):
            raise ValueError(f"controls.{k}.expect required")
        checks = c[k].get("checks") or []
        if not checks:
            raise ValueError(f"controls.{k}.checks: at least one machine-checkable {{metric, op, threshold}}")
        for ch in checks:
            if ch.get("op") not in decision_template.ALLOWED_OPS or not isinstance(ch.get("threshold"), (int, float)) \
                    or not ch.get("metric"):
                raise ValueError(f"controls.{k}.checks: bad check {ch}")
        c[k] = {"expect": str(c[k]["expect"]), "checks": [{"metric": str(x["metric"]), "op": x["op"],
                                                           "threshold": x["threshold"]} for x in checks]}
    pc = decision_template.validate_positive_control(c.get("positive_control"))
    if any(is_null_claim(p) for p in plan["predictions"]) and not pc:
        raise ValueError("a prediction says the effect does NOT appear (upper bound / null); add "
                         "controls.positive_control: an arm where the effect is known to appear, which must pass")
    c["positive_control"] = pc
    plan["controls"] = c
    if pc:
        problems = positive_control_problems(plan["predictions"], pc)
        if problems:
            raise ValueError("positive_control does not test the predicted regime: " + "; ".join(problems))
    for p in plan["predictions"]:  # M7 (review 2): "at least one seed reaches X" is max >= X in disguise
        if p["aggregate"] in ("count_ge", "count_gt") and p["op"] in (">=", ">"):
            k = p["threshold"] + (1 if p["op"] == ">" else 0)
            if k < math.ceil(0.5 * n):
                raise ValueError(f"{p['id']}: a count of {k} of {n} seeds is decided by luck; require at least "
                                 f"ceil(n_seeds/2) = {math.ceil(0.5 * n)}")
    # phase C: two runs of one seed + salt may differ by at most this much per decision metric (sealed in Seal-1)
    tol = plan.get("replication_tolerance")
    probs = determinism.tolerance_problems(tol, plan)
    if probs:
        raise ValueError("; ".join(probs) + ". Declare replication_tolerance: {metric: max |difference| between two "
                         "runs of the same seed and salt} for every prediction metric (0 when the harness is exactly "
                         "deterministic, e.g. CPU numpy/torch with fixed seeds)")
    plan["replication_tolerance"] = {str(k): float(v) for k, v in tol.items()}
    arms = list(dict.fromkeys(["main", "trivial_control", "null_arm"] + list(plan.get("arms") or [])))
    if pc and "positive_control" not in arms:
        arms.append("positive_control")
    plan["arms"] = arms
    muts = plan.get("mutations") or []
    if not muts:
        raise ValueError("at least one mutation")
    for m in muts:
        if m.get("name") not in MUTATIONS or float(m.get("min_abs_delta", 0)) <= 0 or not m.get("metric"):
            raise ValueError(f"bad mutation {m}")
    comp = plan.get("compute") or {}
    if comp.get("kind") not in ("cpu", "gpu"):
        raise ValueError("compute.kind must be cpu|gpu")
    comp["est_hours_per_seed"] = float(comp.get("est_hours_per_seed", 1))
    comp["timeout_hours"] = max(float(comp.get("timeout_hours", 2)), comp["est_hours_per_seed"] * 1.5)
    if comp["kind"] == "cpu" and comp["timeout_hours"] > 3:
        raise ValueError("cpu runs must fit in 3 h per seed; use gpu")
    plan["compute"] = comp
    if len(plan.get("harness_spec", "")) < 200 and "Fixture" not in plan.get("harness_spec", ""):
        raise ValueError("harness_spec too short to build from")
    leaks = threshold_leaks(plan)
    if leaks:
        raise ValueError("builder-visible fields (harness_spec, metrics, arms, positive_control.description) "
                         f"contain numbers equal to predicted thresholds: {leaks}. For each, either reword that "
                         "text or (usually easier, when it is a legitimate setting such as a learning rate or "
                         "grid value) change the THRESHOLD to a value that does not appear anywhere in those fields.")
    return plan


def positive_control_problems(preds: list[dict], pc: dict) -> list[str]:
    """Review 2 N-M1: the positive control must show the effect the null prediction rules out, on the SAME
    metric, at or past the prediction's boundary, with a majority of its seeds (not one lucky seed)."""
    nulls = [p for p in preds if is_null_claim(p) and p["op"] != "!="]
    if not nulls:
        return []
    out = []
    for p in nulls:
        if pc["metric"] != p["metric"]:
            out.append(f"{p['id']}: positive control measures {pc['metric']}, prediction measures {p['metric']}")
            continue
        npc, agg, op, thr = int(pc["n_seeds"]), pc["aggregate"], pc["op"], float(pc["threshold"])
        need = math.ceil(0.5 * npc)
        if p["aggregate"] in ("mean", "median", "max", "min"):  # null: metric stays below t
            t = float(p["threshold"])
            if agg in ("mean", "median", "min") and op in (">=", ">") and thr >= t:
                continue
            if agg in ("count_ge", "count_gt") and float(pc.get("criterion") or -1e18) >= t and op in (">=", ">") \
                    and thr + (1 if op == ">" else 0) >= need:
                continue
            out.append(f"{p['id']}: needs mean/median/min {pc['metric']} >= {t:g} (or a majority of seeds past it)")
        elif p["aggregate"] in ("count_ge", "count_gt"):  # null: (almost) no seed reaches c
            c = float(p["criterion"])
            if agg in ("count_ge", "count_gt") and float(pc.get("criterion") or -1e18) >= c and op in (">=", ">") \
                    and thr + (1 if op == ">" else 0) >= need:
                continue
            if agg in ("mean", "median", "min") and op in (">=", ">") and thr >= c:
                continue
            out.append(f"{p['id']}: needs at least {need} of {npc} positive-control seeds with {pc['metric']} >= {c:g}")
        else:  # count_le / count_lt null: values stay below c on many seeds
            c = float(p["criterion"])
            if agg in ("count_gt", "count_ge") and float(pc.get("criterion") or -1e18) >= c and op in (">=", ">") \
                    and thr + (1 if op == ">" else 0) >= need:
                continue
            out.append(f"{p['id']}: needs at least {need} of {npc} positive-control seeds with {pc['metric']} above {c:g}")
    return out


def _n_total_seeds(plan: dict) -> int:
    pc = plan["controls"].get("positive_control")
    return plan["n_seeds"] + (int(pc["n_seeds"]) if pc else 0)


# ------------------------------------------------------------------ steps: frame .. gate
@DBOS.step()
def step_frame(pid: str) -> dict:
    p = db.project(pid)
    if (done := _replayed(pid, "frame.json")) is not None and _replayed(pid, "family-check.json") is not None:
        return done
    _stage(pid, "FRAME")
    ctx = ""
    if p["mode"].startswith("replay:"):
        ctx = _replay_context(p["mode"].split(":", 1)[1])["summary"]
    ctx = "\n\n".join(x for x in (ctx, attachments.context(pid, attachments.FRAME_CONTEXT_CHARS)) if x)
    out = _replayed(pid, "frame.json")  # family_check failed after framing: don't pay to frame again
    if out is None:
        out = roles.frame(pid, p["hypothesis"], ctx)
        for k in ("title", "claim"):
            if not out.get(k):
                raise ValueError(f"framer returned no {k}")
        _art_json(pid, "frame.json", out)
    db.set_project(pid, title=out["title"][:120])
    db.event(pid, "info", f"Claim: {out['claim']}", stage="FRAME", actor="agent:framer")
    # H6: is this the same claim as an earlier project in another family?
    prior = [{"id": r["id"], "title": r["title"], "hypothesis": r["hypothesis"][:600], "family_id": r["family_id"]}
             for r in db.q("SELECT id, title, hypothesis, family_id FROM studio.projects WHERE id<>%s ORDER BY created_at DESC LIMIT 60", pid)]
    fc = roles.family_check(pid, out["claim"], [{k: x[k] for k in ("id", "title", "hypothesis")} for x in prior])
    fam = {x["id"]: x["family_id"] for x in prior}
    fc["possible_duplicates"] = [d | {"family_id": fam.get(d["id"])} for d in fc.get("possible_duplicates", [])]
    fc["other_family"] = [d for d in fc["possible_duplicates"] if d["family_id"] != p["family_id"]]
    _art_json(pid, "family-check.json", fc)
    if fc["other_family"]:
        db.event(pid, "warn", "Possible re-test of an earlier claim in another family: "
                 + ", ".join(f"{d['id']} ({d.get('reason', '')[:80]})" for d in fc["other_family"]), stage="FRAME")
    return out


@DBOS.step()
def step_scout(pid: str, fr: dict) -> dict:
    if (done := _replayed(pid, "prior-work.json")) is not None:
        return done
    _stage(pid, "SCOUT")
    out = roles.scout(pid, fr)
    _art_json(pid, "prior-work.json", out)
    db.event(pid, "warn" if out.get("overlap") == "UNCHECKED" else "info",
             f"Prior work: {out.get('overlap')} ({out.get('n_papers_searched')} {out.get('source', 'arXiv')} papers read). "
             f"{out.get('summary', '')[:400]}", stage="SCOUT", actor="agent:scout")
    return out


DESIGN_VALIDATION_ATTEMPTS = 4
PLAN_REVIEW_ATTEMPTS = 3
MAX_DESIGN_ROUNDS = 8   # hard cap across automatic redesigns and owner "revise" decisions
STUCK_ROUNDS = 3        # a finding open this many reviewed rounds means the loop is stuck: ask the advisor
FEEDBACK_CAP = 6000     # chars of reviewer feedback handed to the designer
DESIGN_ROLES = ("designer", "plan-reviewer", "advisor")  # model spend that counts against the design loop
LEDGER_STATUSES = ("open", "fixed", "rebuttal_accepted")
SEVERITIES = ("critical", "major", "minor")


def _round_name(name: str, rnd: int) -> str:
    """Design drafts are immutable artefacts per round; the round that reaches a gate decision is copied
    to the canonical names (plan.json, plan-review.json, decision.py, findings.json, recommendation.json)
    by step_finalize_design."""
    stem, ext = name.rsplit(".", 1)
    return f"design/{stem}-r{rnd}.{ext}"


def blocking_findings(review) -> list[dict]:
    """Critical/major items. A finding ledger (list) counts only its OPEN items; a raw review (dict) counts
    all of its findings."""
    if isinstance(review, list):
        return [f for f in review if isinstance(f, dict) and f.get("status") == "open"
                and f.get("severity") in ("critical", "major")]
    return [f for f in ((review or {}).get("findings") or []) if isinstance(f, dict)
            and f.get("severity") in ("critical", "major")]


def _fid_num(fid: str) -> int:
    m = re.fullmatch(r"F(\d+)", str(fid or ""))
    return int(m.group(1)) if m else 0


def merge_ledger(prev_ledger: list[dict] | None, review: dict, rnd: int) -> list[dict]:
    """Pure. Fold one plan review into the finding ledger. Ids are server-assigned (F1, F2, ...) and stable
    across rounds; the reviewer reports on prior OPEN findings by id. A prior open finding the reviewer
    does not mention stays open (fail safe). Closed findings (fixed / rebuttal_accepted) stay closed: a
    regression is a new finding. An unavailable review changes no status."""
    ledger = [{**f, "history": list(f.get("history") or [])} for f in (prev_ledger or []) if isinstance(f, dict)]
    unavailable = (review or {}).get("overall") == "unavailable"
    replies = {}
    for r in ((review or {}).get("prior") or []):
        if isinstance(r, dict) and r.get("id") is not None:
            replies.setdefault(str(r["id"]), r)
    for f in ledger:
        if f.get("status") != "open":
            continue
        if unavailable:
            f["history"].append({"round": rnd, "status": "unreviewed", "note": ""})
            continue
        r = replies.get(str(f["id"]))
        st = r.get("status") if r else None
        st = st if st in LEDGER_STATUSES else "open"
        f["status"] = st
        if st == "open":
            f["rounds_open"] = int(f.get("rounds_open") or 1) + 1
        f["history"].append({"round": rnd, "status": st, "note": str((r or {}).get("note") or "")[:600]})
    if unavailable:
        return ledger
    nxt = max([_fid_num(f.get("id")) for f in ledger] + [0]) + 1
    for x in ((review or {}).get("findings") or []):
        if not isinstance(x, dict):
            continue
        sev = str(x.get("severity") or "").lower()
        ledger.append({"id": f"F{nxt}", "reviewer_id": str(x.get("id") or "")[:40], "first_round": rnd,
                       "severity": sev if sev in SEVERITIES else (sev or "major"),
                       "title": str(x.get("title") or "")[:300], "explanation": str(x.get("explanation") or "")[:2000],
                       "status": "open", "rounds_open": 1,
                       "history": [{"round": rnd, "status": "open", "note": "new"}]})
        nxt += 1
    return ledger


def _rebuttal(plan: dict, f: dict) -> str:
    """The designer's answer to finding `f`, taken from plan["risks"] (by id, else by title)."""
    risks = [str(r) for r in (plan.get("risks") or []) if r] if isinstance(plan.get("risks"), list) else \
        ([str(plan["risks"])] if plan.get("risks") else [])
    pat = re.compile(r"\b" + re.escape(str(f.get("id"))) + r"\b")
    hits = [r for r in risks if pat.search(r)] or [r for r in risks if f.get("title") and str(f["title"]).lower() in r.lower()]
    return " | ".join(hits)[:1200]


def prior_for_review(ledger: list[dict], plan: dict) -> list[dict]:
    return [{"id": f["id"], "severity": f.get("severity"), "title": f.get("title"),
             "explanation": str(f.get("explanation") or "")[:1200], "designer_rebuttal": _rebuttal(plan, f)}
            for f in ledger if f.get("status") == "open"]


def design_feedback(ledger: list[dict]) -> str:
    """Pure. What the designer is told after a review: open findings to fix, fixed findings that must not
    come back, and rebuttals the reviewer accepted. Capped at FEEDBACK_CAP characters."""
    open_ = sorted((f for f in ledger if f.get("status") == "open"),
                   key=lambda f: (SEVERITIES.index(f["severity"]) if f.get("severity") in SEVERITIES else 1, _fid_num(f.get("id"))))
    fixed = [f for f in ledger if f.get("status") == "fixed"]
    accepted = [f for f in ledger if f.get("status") == "rebuttal_accepted"]
    out = ["An independent pre-seal reviewer keeps a ledger of findings on your design (stable ids)."]
    if open_:
        out.append("\nOPEN findings - fix each one:")
        out += [f"- {f['id']} [{f.get('severity')}] {f.get('title')}: {str(f.get('explanation') or '')[:600]}"
                + (f" (open for {f.get('rounds_open')} rounds)" if int(f.get("rounds_open") or 1) > 1 else "")
                for f in open_]
    if fixed:
        out.append("\nFIXED earlier - must not regress:")
        out += [f"- {f['id']} {f.get('title')}: {str(f.get('explanation') or '').splitlines()[0][:160] if f.get('explanation') else ''}"
                for f in fixed]
    if accepted:
        out.append("\nREBUTTALS the reviewer accepted - keep those parts as they are:")
        out += [f"- {f['id']} {f.get('title')}" for f in accepted]
    tail = ("\n\nIf you are sure an open finding is wrong, keep that part and answer it in \"risks\" by id "
            "(\"reviewer finding F3 rejected because ...\"); the reviewer reads your answer.")
    body, cut = "\n".join(out), "\n[feedback truncated]"
    if len(body) + len(tail) > FEEDBACK_CAP:
        body = body[:FEEDBACK_CAP - len(tail) - len(cut)] + cut
    return body + tail


def loop_decision(counts: list[int], ledger: list[dict], overall: str | None, rnd: int, spend_usd: float,
                  budget_usd: float, max_rounds: int = MAX_DESIGN_ROUNDS, fixed: bool = False) -> dict:
    """Pure. counts: open-blocking finding counts of each reviewed round of this gate cycle, oldest first
    (the last one is the current round). Redesign only while the loop makes progress; a stalled loop
    (plateau or a stuck finding) asks the advisor; everything else opens the gate."""
    blocking = blocking_findings(ledger)
    if fixed:
        return {"action": "gate", "reason": "fixed fixture/replay design: no automatic redesign"}
    if overall == "unavailable":
        return {"action": "gate", "reason": "the plan reviewer was unavailable"}
    if not blocking:
        return {"action": "gate", "reason": "no open critical/major findings"}
    if rnd >= max_rounds:
        return {"action": "gate", "reason": f"design round limit ({max_rounds}) reached"}
    if spend_usd >= budget_usd:
        return {"action": "gate", "reason": f"design-loop model spend ${spend_usd:.2f} reached the ${budget_usd:.2f} limit"}
    stuck = [f["id"] for f in ledger if f.get("status") == "open" and int(f.get("rounds_open") or 1) >= STUCK_ROUNDS]
    if stuck:
        return {"action": "advise", "reason": f"stuck: finding(s) {', '.join(stuck)} open for {STUCK_ROUNDS}+ rounds"}
    cur, prior = (counts or [len(blocking)])[-1], list(counts or [])[:-1]
    if not prior or cur < min(prior):
        return {"action": "redesign", "reason": f"{cur} open critical/major finding(s)"
                + (f", down from {min(prior)}" if prior else "")}
    best, nonimp = counts[0], 0
    for c in counts[1:]:
        if c < best:
            best = c
        else:
            nonimp += 1
    if nonimp >= 2:
        return {"action": "advise", "reason": f"plateau: {cur} open critical/major finding(s), no progress in {nonimp} rounds"}
    return {"action": "redesign", "reason": f"{cur} open critical/major finding(s), not fewer than {min(prior)} "
                                            "(one non-improving round allowed)"}


REC_ACTIONS = ("approve", "revise", "reject")


def clamp_recommendation(rec, ledger: list[dict]) -> dict:
    """Pure. Normalise the advisor's reply; approve becomes null while any critical finding is open, and
    revise without a note becomes null."""
    rec = rec if isinstance(rec, dict) else {}
    action = rec.get("action") if rec.get("action") in REC_ACTIONS else None
    ids = {str(f.get("id")) for f in ledger}
    out = {"action": action, "rationale": str(rec.get("rationale") or "")[:2000],
           "revise_note": str(rec.get("revise_note") or "").strip()[:4000],
           "addresses": [str(a) for a in (rec.get("addresses") or []) if str(a) in ids][:50] if isinstance(rec.get("addresses"), list) else []}
    crit = [f["id"] for f in ledger if f.get("status") == "open" and f.get("severity") == "critical"]
    if action == "approve" and crit:
        out["action"], out["clamped"] = None, f"approve withheld: critical finding(s) {', '.join(crit)} still open"
    if action == "revise" and not out["revise_note"]:
        out["action"], out["clamped"] = None, "revise without a note"
    if out["action"] != "revise":
        out["revise_note"] = ""
    return out


def auto_approve_check(plan: dict, review: dict, ledger: list[dict], rec: dict | None, family: dict | None,
                       visibility: str, enabled: bool) -> str | None:
    """Pure. None if policy may approve this design without the owner, else the reason it may not."""
    if not enabled:
        return "auto-approve is off"
    if (plan.get("compute") or {}).get("kind") != "cpu":
        return "not cpu compute"
    try:
        if float((plan.get("estimate") or {}).get("gpu_usd_max", 1)) != 0:
            return "GPU spend estimated"
    except (TypeError, ValueError):
        return "no usable estimate"
    if (review or {}).get("overall") != "sound":
        return f"plan review is {(review or {}).get('overall')!r}, not sound"
    if blocking_findings(ledger):
        return "open critical/major findings"
    if (rec or {}).get("action") != "approve":
        return "the advisor did not recommend approve"
    if (family or {}).get("possible_duplicates"):
        return "possible duplicate of an earlier claim"
    if visibility != "private":
        return "project is not private"
    return None


@DBOS.step()
def step_design(pid: str, fr: dict, sc: dict, rnd: int = 1, review_fb: str = "") -> dict:
    p = db.project(pid)
    if (done := _replayed(pid, _round_name("plan.json", rnd))) is not None:
        return done
    _stage(pid, "DESIGN", "DESIGN started" if rnd == 1 else f"DESIGN round {rnd} started")
    if p["mode"].startswith("fixture:"):
        plan = json.loads((ROOT / "fixtures" / p["mode"].split(":", 1)[1] / "plan.json").read_text())
        plan = _validate_plan(plan)
    else:
        extra = _replay_context(p["mode"].split(":", 1)[1])["design"] if p["mode"].startswith("replay:") else ""
        extra = "\n\n".join(x for x in (extra, attachments.context(pid, attachments.DESIGN_CONTEXT_CHARS)) if x)
        fb, plan, errors = review_fb, None, []
        for _ in range(DESIGN_VALIDATION_ATTEMPTS):
            try:
                plan = _validate_plan(roles.design(pid, fr, sc, extra, fb))
                break
            except (ValueError, KeyError, TypeError) as e:
                errors.append(str(e))
                fb = ((review_fb + "\n\n" if review_fb else "")
                      + "Validation rejected your earlier attempts. Your next design must satisfy ALL of these at "
                        "once (fixing one must not undo another):\n"
                      + "\n".join(f"{i}. {x}" for i, x in enumerate(dict.fromkeys(errors), 1)))
                db.event(pid, "warn", f"design rejected by validation: {e}", stage="DESIGN")
        if plan is None:
            if rnd > 1:  # keep the last valid round as the canonical record for the report/reveal
                _finalize_design(pid, rnd - 1)
            raise Stop("INCONCLUSIVE", f"designer could not produce a valid pre-registration: {fb}")
    dec = decision_template.render(plan["predictions"], plan["min_valid_seeds"], plan["controls"].get("positive_control"))
    objstore.save_artefact(pid, _round_name("decision.py", rnd), dec, "text/x-python")
    plan["design_round"] = rnd
    comp = plan["compute"]
    n_total = _n_total_seeds(plan)
    est_gpu = round(n_total * compute.gpu_reservation(int(comp["timeout_hours"] * 3600)), 2) if comp["kind"] == "gpu" else 0.0
    plan["estimate"] = {"gpu_usd_max": est_gpu, "gpu_hours": round(n_total * comp["est_hours_per_seed"], 2)
                        if comp["kind"] == "gpu" else 0, "seeds": n_total,
                        "pool": "ibm-l40s-spot" if comp["kind"] == "gpu" else "cpu-worker"}
    plan["estimate"]["gpu_usd"] = round(plan["estimate"]["gpu_hours"] * S.ibm_rate_usd_h, 2)
    _art_json(pid, _round_name("plan.json", rnd), plan)
    db.event(pid, "info", f"Pre-registration drafted (round {rnd}): {len(plan['predictions'])} prediction(s), {plan['n_seeds']} seeds"
             + (f" + {plan['controls']['positive_control']['n_seeds']} positive-control seeds" if plan["controls"].get("positive_control") else "")
             + f", {comp['kind']} (est GPU ${plan['estimate']['gpu_usd']}, max ${est_gpu}).", stage="DESIGN", actor="agent:designer")
    return plan


@DBOS.step()
def step_plan_review(pid: str, plan: dict, rnd: int = 1) -> dict:
    """M7: a cheap independent reviewer reads the plan BEFORE it is sealed. Its reply is folded into the
    finding ledger design/findings-r{rnd}.json (stable ids across rounds); step_loop_decide reads it."""
    review = _replayed(pid, _round_name("plan-review.json", rnd))
    prev_ledger = (_replayed(pid, _round_name("findings.json", rnd - 1)) or []) if rnd > 1 else []
    if review is None:
        prior = prior_for_review(prev_ledger, plan)
        for i in range(PLAN_REVIEW_ATTEMPTS):  # the LLM layer retries transport errors; this covers empty or
            try:                                # unparseable replies
                review = roles.plan_review(pid, plan, prior)
                break
            except Exception as e:  # noqa: BLE001 - never blocks the gate; the gate says the review is missing
                review = {"overall": "unavailable", "findings": [], "error": str(e)[:300]}
                db.event(pid, "warn", f"plan review attempt {i + 1} failed: {str(e)[:200]}", stage="DESIGN")
        _art_json(pid, _round_name("plan-review.json", rnd), review)
        db.event(pid, "warn" if blocking_findings(review) else "info",
                 f"Pre-seal plan review (round {rnd}): {review.get('overall')}, {len(review.get('findings') or [])} "
                 f"new finding(s), {len(blocking_findings(review))} critical/major", stage="DESIGN", actor="agent:plan-reviewer")
    if _replayed(pid, _round_name("findings.json", rnd)) is None:  # crash between the two saves: no model call
        ledger = merge_ledger(prev_ledger, review, rnd)
        _art_json(pid, _round_name("findings.json", rnd), ledger)
    return review


def _design_spend(pid: str) -> float:
    r = db.q1("SELECT coalesce(sum(usd), 0) AS s FROM studio.spend WHERE project_id=%s AND kind='llm' "
              "AND detail->>'role' = ANY(%s)", pid, list(DESIGN_ROLES))
    return float(r["s"]) if r else 0.0


@DBOS.step()
def step_design_spend_mark(pid: str, cycle_start: int) -> float:
    """Design-stage model spend when a gate cycle starts. The loop's spend cap counts from here, so an
    owner's Revise gets a fresh budget; recorded by DBOS, so a replay uses the same baseline."""
    spend = _design_spend(pid)
    db.event(pid, "info", f"Design loop from round {cycle_start}: spend baseline ${spend:.2f}, cap "
             f"${S.design_loop_llm_usd:.2f} for this cycle", stage="DESIGN")
    return spend


@DBOS.step()
def step_loop_decide(pid: str, rnd: int, cycle_start: int, fixed: bool = False, baseline: float = 0.0) -> dict:
    """Decide what follows a reviewed design round, from artefacts, policy and spend only (P1): redesign,
    ask the advisor, or open the gate. Also returns the designer feedback for a redesign. The spend cap is
    per gate cycle (spend since `baseline`) and is checked after a round, so one round can overshoot it."""
    ledgers = {k: _load_json(pid, _round_name("findings.json", k)) for k in range(cycle_start, rnd + 1)}
    ledger = ledgers.get(rnd) or []
    counts = [len(blocking_findings(lg)) for k, lg in sorted(ledgers.items()) if lg is not None]
    review = _load_json(pid, _round_name("plan-review.json", rnd)) or {}
    spend = max(0.0, _design_spend(pid) - float(baseline or 0.0))
    d = loop_decision(counts, ledger, review.get("overall"), rnd, spend, S.design_loop_llm_usd, MAX_DESIGN_ROUNDS, fixed)
    d.update(n_blocking=len(blocking_findings(ledger)), review_missing=review.get("overall") == "unavailable",
             feedback=design_feedback(ledger) if blocking_findings(ledger) else "")
    db.event(pid, "info", f"Design loop after round {rnd}: {d['action']} ({d['reason']})", stage="DESIGN",
             data={"action": d["action"], "reason": d["reason"], "counts": counts, "cycle_spend_usd": round(spend, 2)})
    return d


@DBOS.step()
def step_gate_recommend(pid: str, rnd: int) -> dict:
    """The advisor's recommendation for the design at the gate. Any failure other than a model outage or a
    budget refusal (those reach the caller, which degrades to no recommendation) is saved as action null:
    the advisor never blocks the gate."""
    if (done := _replayed(pid, _round_name("recommendation.json", rnd))) is not None:
        return done
    plan = _load_json(pid, _round_name("plan.json", rnd)) or {}
    ledger = _load_json(pid, _round_name("findings.json", rnd)) or []
    try:
        rec = clamp_recommendation(roles.gate_advise(pid, plan, ledger, plan.get("estimate"),
                                                     _load_json(pid, "family-check.json")), ledger)
    except (llm.ModelUnavailable, llm.BudgetExceeded):
        raise
    except Exception as e:  # noqa: BLE001
        rec = {"action": None, "rationale": f"advisor failed: {str(e)[:300]}", "revise_note": "", "addresses": []}
    rec["round"] = rnd
    _art_json(pid, _round_name("recommendation.json", rnd), rec)
    db.event(pid, "info", f"Advisor (round {rnd}): {rec['action'] or 'no recommendation'}"
             + (f" - {rec['rationale'][:300]}" if rec.get("rationale") else ""), stage="GATE", actor="agent:advisor")
    return rec


def _recommend(pid: str, rnd: int) -> dict:
    try:
        return _model_step(pid, "GATE", step_gate_recommend, pid, rnd, park=False)
    except (_ModelGaveUp, llm.BudgetExceeded) as e:
        return {"action": None, "rationale": f"advisor unavailable: {str(e)[:200]}", "revise_note": "",
                "addresses": [], "round": rnd}


@DBOS.step()
def step_advisor_revise(pid: str, rnd: int, rec: dict, feedback: str) -> str:
    """The loop stalled and the advisor proposed a concrete change: apply it once per gate cycle."""
    db.event(pid, "audit", f"Advisor sent design round {rnd} back for revision (non-binding direction): "
             f"{rec.get('revise_note', '')[:500]}", stage="DESIGN", actor="agent:advisor")
    return ("An automatic gate advisor (not the owner; non-binding: if you disagree, say why in \"risks\") "
            f"suggests this change:\n{rec.get('revise_note', '')}" + ("\n\n" + feedback if feedback else ""))


@DBOS.step()
def step_auto_approve(pid: str, rnd: int, plan: dict, rec: dict) -> bool:
    """Owner decision 2026-11-16: $0 CPU designs may be approved by policy, behind a flag that is OFF by
    default (ARCHLAB_AUTO_APPROVE_CPU)."""
    if not S.auto_approve_cpu:
        return False
    p = db.project(pid) or {}
    why = auto_approve_check(plan, _load_json(pid, _round_name("plan-review.json", rnd)) or {},
                             _load_json(pid, _round_name("findings.json", rnd)) or [], rec,
                             _load_json(pid, "family-check.json"), p.get("visibility", ""), True)
    if why:
        db.event(pid, "info", f"Auto-approve not applied: {why}", stage="GATE")
        return False
    db.event(pid, "audit", f"Design round {rnd} approved by policy (cpu, $0 GPU, sound review, advisor approve)",
             stage="GATE", actor="policy:auto-cpu")
    alerts.send(f"{pid} ({p.get('title', '')[:60]}) design round {rnd} was auto-approved by policy ($0 CPU). "
                f"{S.public_url}/p/{pid}", key=f"auto-approve:{pid}:{rnd}", every_h=24 * 30)
    return True


@DBOS.step()
def step_gate_open(pid: str, plan: dict, n_blocking: int = 0, review_missing: bool = False, rec: dict | None = None,
                   stop_reason: str = "", cycle: int = 1) -> None:
    rnd = plan.get("design_round", 1)
    action = (rec or {}).get("action")
    db.set_project(pid, stage="GATE", status="waiting_gate")
    db.event(pid, "gate", f"Approval needed (design round {rnd}): {plan['compute']['kind']} "
             f"compute, estimated GPU spend ${plan['estimate']['gpu_usd']} (reserved at most ${plan['estimate']['gpu_usd_max']})."
             + (f" Plan review still reports {n_blocking} open critical/major finding(s)." if n_blocking else "")
             + (f" Design loop stopped: {stop_reason}." if stop_reason else "")
             + (f" Advisor recommends: {action}." if action else " No advisor recommendation.")
             + (" NO independent plan review is available for this design (the reviewer failed): read the plan "
                "yourself, or use Revise for a fresh design and review." if review_missing else ""),
             stage="GATE", data={**plan["estimate"], "round": rnd, "stop_reason": stop_reason, "recommendation": action})
    p = db.project(pid)
    rationale = str((rec or {}).get("rationale") or "")[:300]
    alerts.send(f"{pid} ({(p or {}).get('title', '')[:60]}) is waiting at the gate (design round {rnd}"
                + (f", {n_blocking} open critical/major finding(s)" if n_blocking else "") + "). "
                + (f"Advisor: {action.upper()} - {rationale}" if action else "Advisor: no recommendation.")
                + f" {S.public_url}/p/{pid}", key=f"gate-open:{pid}:{rnd}:{cycle}", every_h=24 * 30)


@DBOS.step()
def step_gate_stale(pid: str, msg: dict, rnd: int) -> None:
    """A gate message for another design round (a stale form): ignored; the gate stays open."""
    db.set_project(pid, status="waiting_gate")
    db.event(pid, "warn", f"Ignored a gate decision ({msg.get('decision')} by {msg.get('actor')}) for design round "
             f"{msg.get('round')}: the open gate is round {rnd}.", stage="GATE")


@DBOS.step()
def step_finalize_design(pid: str, rnd: int) -> None:
    """Copy the round that reached a decision to the canonical artefact names used by seal-1, the report
    and the reveal. Idempotent: an existing canonical artefact is left alone."""
    _finalize_design(pid, rnd)


def _finalize_design(pid: str, rnd: int) -> None:
    for name in ("plan.json", "plan-review.json", "decision.py", "findings.json", "recommendation.json"):
        if objstore.load_artefact(pid, name) is not None:
            continue
        b = objstore.load_artefact(pid, _round_name(name, rnd))
        if b is not None:
            objstore.save_artefact(pid, name, b, "text/x-python" if name.endswith(".py") else "application/json")


@DBOS.step()
def step_gate_record(pid: str, msg: dict, rec: dict | None = None) -> None:
    advised = (rec or {}).get("action")
    db.event(pid, "audit", f"Gate {msg['decision']} by {msg['actor']}" + (f": {msg['note']}" if msg.get("note") else ""),
             stage="GATE", actor=msg["actor"],
             data={"round": msg.get("round"), "decision": msg["decision"], "advisor": advised,
                   "agrees_with_advisor": (advised == msg["decision"]) if advised else None})


# ------------------------------------------------------------------ seal-1
def _eval_salt(pid: str) -> int:
    """The salt full-scale runs get. Written once: by step_beacon (schema v2) or, for projects sealed before
    archlab-wf-8, at their Seal-1. The core never draws a salt any more."""
    r = db.q1("SELECT salt FROM studio.eval_salts WHERE project_id=%s", pid)
    if not r:
        raise SealError(f"{pid}: no evaluation salt yet (it is derived from the drand beacon after Seal-2)")
    return int(r["salt"])


def salt_hash(salt: int) -> str:
    """Schema v1 salt commitment (kept for verifying projects sealed before archlab-wf-8)."""
    return hashlib.sha256(int(salt).to_bytes(8, "big")).hexdigest()


def seal1_tolerance(plan: dict) -> dict:
    """Review F8: a plan designed before archlab-wf-8 (resumed after the upgrade, not yet sealed) has no
    replication_tolerance. It is not rejected: it is sealed as v2 with the strictest tolerance (0 for every
    decision metric), so CHECK then requires bit-identical decision metrics. Never a downgrade to v1."""
    tol = plan.get("replication_tolerance")
    if tol is None:
        return {m: 0.0 for m in determinism.decision_metrics(plan)}
    return tol


@DBOS.step(retries_allowed=True, max_attempts=4, interval_seconds=20, backoff_rate=2)
def step_seal1(pid: str, plan: dict) -> dict:
    p = db.project(pid)
    _stage(pid, "SEAL-1")
    n_total = _n_total_seeds(plan)
    blk = db.q1("SELECT lower(seeds) AS s, upper(seeds) AS e FROM studio.seed_blocks WHERE project_id=%s", pid)
    if not blk:
        db.q("SELECT studio.allocate_seeds(%s, %s, %s)", pid, p["family_id"], n_total)
        blk = db.q1("SELECT lower(seeds) AS s, upper(seeds) AS e FROM studio.seed_blocks WHERE project_id=%s", pid)
    lo, hi = int(blk["s"]), int(blk["e"])
    arm_seeds = {"main": {"start": lo, "end": lo + plan["n_seeds"]}}
    if plan["controls"].get("positive_control"):
        arm_seeds["positive_control"] = {"start": lo + plan["n_seeds"], "end": hi}
    dec = objstore.load_artefact(pid, "decision.py")
    fr = _load_json(pid, "frame.json") or {}
    fc = _load_json(pid, "family-check.json") or {}
    pc = plan["controls"].get("positive_control")
    doc = validate_seal1({
        "kind": "seal-1", "schema_version": 2, "project_id": pid, "family_id": p["family_id"],
        "claim": fr.get("claim", p["hypothesis"]),
        "predictions": plan["predictions"], "seeds": {"start": lo, "end": hi}, "arm_seeds": arm_seeds,
        "min_valid_seeds": plan["min_valid_seeds"],
        "controls": {"trivial_control": plan["controls"]["trivial_control"], "null_arm": plan["controls"]["null_arm"],
                     "positive_control": ({k: pc[k] for k in ("metric", "aggregate", "criterion", "op", "threshold", "n_seeds",
                                                              "description", "expect")} if pc else None),
                     "mutations": [{"name": m["name"], "metric": m["metric"], "min_abs_delta": float(m["min_abs_delta"])}
                                   for m in plan["mutations"]]},
        "decision": {"path": "decision.py", "sha256": hashlib.sha256(dec).hexdigest()},
        "eval_salt_rule": beacon.salt_rule(), "replication_tolerance": seal1_tolerance(plan),
        "rekor_log": {"log": rekor.REKOR_URL, "operator_key_sha256": rekor.key_sha256(_operator_key()[1])},
        "visibility": p["visibility"], "max_attempts_per_seed": plan["max_attempts_per_seed"],
        "inputs": attachments.manifest(pid),
        "compute": plan["compute"], "plan_sha256": hashlib.sha256(canonical(plan)).hexdigest(),
        "family": {"family_id": p["family_id"], "parent_id": p["parent_id"],
                   "possible_duplicates_elsewhere": [d["id"] for d in fc.get("other_family", [])]},
    })
    return integrity.seal(pid, "seal-1", doc)


def _operator_key() -> tuple[str, str]:
    """(private, public) PEM of the long-lived operator Rekor key: a k8s Secret mounted as a file
    (ARCHLAB_OPERATOR_KEY_FILE); must be the current pinned OPERATOR_KEYS entry. Never logged, never in the DB."""
    return rekor.load_operator_key(S.operator_key_file)


# ------------------------------------------------------------------ build + check
def _workspace(pid: str, plan: dict, feedback: str) -> tuple[bytes, str]:
    """What the builder sees: contract + a STRUCTURED spec. No summary, predictions, control expectations
    or thresholds (review H3)."""
    p = db.project(pid)
    files = {"CONTRACT.md": (ROOT / "runtime" / "CONTRACT.md").read_bytes(),
             "plan.json": json.dumps(_builder_spec(plan), indent=2).encode(),
             "TASK.md": (f"# Build task for project {pid}\n\nImplement harness/ per plan.json and CONTRACT.md.\n"
                         + (f"\n## Feedback from the previous attempt (fix this)\n{feedback}\n" if feedback else "")).encode()}
    files.update(attachments.builder_files(pid))  # owner's data/code files under inputs/ (never prose - H3)
    if p["mode"].startswith("replay:"):
        src = ROOT / "fixtures" / "replay" / p["mode"].split(":", 1)[1]
        for f in sorted(src.glob("source/*")):
            files[f"source/{f.name}"] = f.read_bytes()
        camp = src / "provenance" / "campaign.json"
        if camp.exists():  # hashes only - never outcomes
            c = json.loads(camp.read_text())
            sealed = {"source_sha256": c.get("source_sha256", {}),
                      "sealed_eval_salt_sha256": c.get("sealed_eval_salt_sha256"),
                      "salt_hash_method": "sha256(int(eval_salt.txt).to_bytes(4, 'big')) - NOT the text file"}
            files["source/SEALED_HASHES.json"] = json.dumps(sealed, indent=2, sort_keys=True).encode()
    blob = gittree.tar_files(files)
    return blob, hashlib.sha256(blob).hexdigest()


@DBOS.step()
def step_build_start(pid: str, plan: dict, attempt: int, feedback: str) -> dict:
    p = db.project(pid)
    _stage(pid, "BUILD", f"BUILD attempt {attempt} started")
    if p["mode"].startswith("fixture:"):
        hdir = ROOT / "fixtures" / p["mode"].split(":", 1)[1] / "harness"
        files = {str(f.relative_to(hdir)).replace("\\", "/"): f.read_bytes() for f in sorted(hdir.rglob("*")) if f.is_file()}
        blob = gittree.tar_files(files)
        art = objstore.save_artefact(pid, f"harness-a{attempt}.tar.gz", blob, "application/gzip")
        db.event(pid, "info", "Fixture harness supplied (no builder agent).", stage="BUILD")
        return {"job": None, "harness_key": art["key"], "harness_sha": art["sha256"]}
    llm.check_budget(pid, reserve=BUILDER_RESERVE_USD)  # M12: the builder spends outside llm.chat
    ws, ws_sha = _workspace(pid, plan, feedback)
    wkey = f"projects/{pid}/build/a{attempt}/workspace.tar.gz"
    if not objstore.exists(wkey):
        objstore.put(wkey, ws, "application/gzip")
    hkey, lkey = f"projects/{pid}/build/a{attempt}/harness.tar.gz", f"projects/{pid}/build/a{attempt}/builder-log.txt"
    cfg = {"workspace_url": objstore.presign_get(wkey, 86400), "workspace_sha256": ws_sha,
           "harness_put_url": objstore.presign_put(hkey, 86400, "application/gzip"),
           "log_put_url": objstore.presign_put(lkey, 86400, "text/plain"),
           "base_url": S.litellm_base, "model": S.model_builder, "small_model": S.model_builder_small,
           "max_turns": 90,
           "prompt": "Read TASK.md, CONTRACT.md and plan.json (and source/ and inputs/ if present), then build harness/ exactly as specified. "
                     "Run every smoke check listed in CONTRACT.md before you finish."}
    name = compute.cpu_job_name(pid, "build", 0, attempt)
    key, alias = llmkeys.mint_builder_key(pid, attempt)  # M3: $15 / 4 h / builder models / model-call routes only
    m = k8s.worker_job(name, image=S.runtime_image, command=["python", "/opt/archlab/builder.py"],
                       env={"BUILD": json.dumps(cfg), "ARCHLAB_LITELLM_KEY": key, **k8s.PROXY_ENV_BUILD},
                       cpu="2", memory="8Gi", deadline_s=3 * 3600,
                       labels=compute.job_labels(pid, "build", 0, attempt, "build"))
    k8s.create_job(m)
    return {"job": name, "harness_key": hkey, "log_key": lkey, "llm_key_alias": alias}  # N-L1: never the key


@DBOS.step(retries_allowed=True, max_attempts=4, interval_seconds=20, backoff_rate=2)
def step_job_status(name: str) -> str:
    return k8s.job_state(name)


@DBOS.step()
def step_build_collect(pid: str, b: dict, attempt: int) -> dict:
    if b.get("llm_key_alias"):
        llmkeys.revoke_alias(b["llm_key_alias"])
    if b.get("job"):
        try:
            log = objstore.get(b["log_key"])
            objstore.save_artefact(pid, f"builder-log-a{attempt}.txt", log, "text/plain")
            first = log.split(b"\n", 1)[0]
            meta = json.loads(first) if first.startswith(b"{") else {}
            if meta.get("cost_usd"):
                db.add_spend(pid, "llm", float(meta["cost_usd"]), {"role": "builder", "attempt": attempt, "source": "agent-sdk"})
            db.event(pid, "info", f"Builder finished: {meta.get('turns')} turns, ${float(meta.get('cost_usd') or 0):.2f} (agent-reported), "
                     f"{meta.get('wall_s')} s", stage="BUILD", actor="agent:builder", data=meta)
        except Exception as e:  # noqa: BLE001
            db.event(pid, "warn", f"builder log unavailable: {e}", stage="BUILD")
        try:
            blob = objstore.get(b["harness_key"])
        except Exception:  # noqa: BLE001
            return {"ok": False, "error": "builder uploaded no harness"}
        art = objstore.save_artefact(pid, f"harness-a{attempt}.tar.gz", blob, "application/gzip")
        b = {**b, "harness_key": art["key"], "harness_sha": art["sha256"]}
    blob = objstore.get(b["harness_key"])
    files = gittree.files_from_tar(blob)
    if "run.py" not in files:
        return {"ok": False, "error": "harness has no run.py"}
    canon = gittree.tar_files(files)  # canonical archive (stable bytes) is what runs and what is sealed
    art = objstore.save_artefact(pid, f"harness-a{attempt}-canonical.tar.gz", canon, "application/gzip")
    return {"ok": True, "harness_key": art["key"], "harness_sha": art["sha256"], "tree": gittree.tree_hash(files),
            "files": sorted(files)}


def _cpu_run(pid: str, h: dict, *, seed: int, attempt: int, scale: str, mutation: str, arm: str, tag: str,
             timeout_s: int, image: str, cpu: str = "2", memory: str = "6Gi", eval_salt: int | None = None) -> dict:
    spec = compute.job_spec(pid, harness_key=h["harness_key"], harness_sha=h["harness_sha"], harness_tree=h["tree"],
                            image_digest=image, seed=seed, attempt=attempt, scale=scale, mutation=mutation, arm=arm,
                            timeout_s=timeout_s, tag=tag, eval_salt=eval_salt)
    name = compute.cpu_job_name(pid, tag, seed, attempt)
    compute.dispatch_cpu(name, spec, project_id=pid, tag=tag, cpu=cpu, memory=memory,
                         inline_runner=image != S.runtime_image)
    return {"name": name, "spec": spec}


@DBOS.step()
def check_image(plan: dict) -> str:
    """Review 2 N-M2: checks run on the image that will be sealed and run (CPU mode for GPU projects)."""
    return S.gpu_image if plan["compute"]["kind"] == "gpu" else cpu_run_image()


def cpu_run_image() -> str:
    """Phase C: CPU projects check and run in the public slim run image (runtime/Dockerfile.run) once
    ARCHLAB_RUN_IMAGE names its pushed digest; until then in the builder/runtime image, as before."""
    return S.run_image or S.runtime_image


def step_check_start(pid: str, h: dict, plan: dict, seed: int, attempt: int) -> list[dict]:
    _stage(pid, "CHECK", "Mechanical checks: smoke runs of every arm and mutation, plus a hidden-salt check "
                         "(no agent involved)")
    runs = [("main", "none"), ("trivial_control", "none"), ("null_arm", "none")]
    if plan["controls"].get("positive_control"):
        runs.append(("positive_control", "none"))
    runs += [("main", m["name"]) for m in plan["mutations"]]
    out = []
    for arm, mut in runs:
        tag = f"chk{attempt}-{arm[:4]}-{mut[:7]}".replace("_", "")
        out.append({"arm": arm, "mutation": mut, **_cpu_run(pid, h, seed=seed, attempt=1, scale="smoke", mutation=mut,
                                                             arm=arm, tag=tag, timeout_s=900, image=check_image(plan),
                                                             cpu="1", memory="3Gi")})
    # M5 (review 2): the held-out data must actually come from --eval-salt: two salts, same seed.
    # Phase C: salt1 runs twice (salt1, salt1b) - the determinism class Seal-2 seals.
    for k, salt in (("salt1", 1_000_003), ("salt2", 2_000_029), ("salt1b", 1_000_003)):
        out.append({"arm": "main", "mutation": k, **_cpu_run(pid, h, seed=seed, attempt=1, scale="smoke", mutation="none",
                                                             arm="main", tag=f"chk{attempt}-{k}", timeout_s=900,
                                                             image=check_image(plan), cpu="1", memory="3Gi",
                                                             eval_salt=salt)})
    return out


@DBOS.step()
def step_check_collect(pid: str, runs: list[dict], plan: dict) -> dict:
    res = {}
    for r in runs:
        rr = compute.read_result(r["spec"])
        res[f"{r['arm']}/{r['mutation']}"] = rr or {"status": "failed", "error": "no result uploaded"}
    _art_json(pid, f"checks-{runs[0]['name']}.json", res)
    failed = {k: v.get("error") for k, v in res.items() if v.get("status") != "ok"}
    if failed:
        return {"ok": False, "error": f"smoke runs failed: {failed}", "results": res}
    base = res["main/none"]["metrics"]
    muts, problems = [], []
    for m in plan["mutations"]:
        mv = res[f"main/{m['name']}"]["metrics"]
        if m["metric"] not in base or m["metric"] not in mv:
            problems.append(f"metric {m['metric']} missing in smoke results")
            continue
        muts.append({"name": m["name"], "baseline": base[m["metric"]], "mutated": mv[m["metric"]]})
        if abs(mv[m["metric"]] - base[m["metric"]]) < float(m["min_abs_delta"]):
            problems.append(f"mutation {m['name']} moved {m['metric']} from {base[m['metric']]:.4f} to "
                            f"{mv[m['metric']]:.4f} (|delta| < sealed {m['min_abs_delta']}): the harness is insensitive")
    pred_metrics = {p["metric"] for p in plan["predictions"]}
    missing = pred_metrics - set(base)
    if missing:
        problems.append(f"predicted metrics {sorted(missing)} not produced")
    if res.get("main/salt1", {}).get("metrics") == res.get("main/salt2", {}).get("metrics"):
        problems.append("the harness ignores --eval-salt: two different salts gave identical results, so held-out "
                        "data is not derived from the hidden salt (CONTRACT)")
    controls = {"trivial_control": res["trivial_control/none"]["metrics"], "null_arm": res["null_arm/none"]["metrics"]}
    pc = plan["controls"].get("positive_control")
    if pc:
        controls["positive_control"] = res["positive_control/none"]["metrics"]
        if pc["metric"] not in controls["positive_control"]:
            problems.append(f"positive_control arm does not produce {pc['metric']}")
    # H5: sealed control checks, evaluated mechanically (same rule Seal-2 re-applies)
    problems += control_failures({"controls": plan["controls"]}, controls)
    det = determinism_block(res.get("main/salt1") or {}, res.get("main/salt1b") or {}, plan)
    # review F8: a project sealed under schema v1 (Seal-1 before archlab-wf-8) is not held to v2 rules
    if det["problems"] and beacon.uses_beacon(_seal_doc(pid, "seal-1")):
        problems.append("the harness is not reproducible: " + "; ".join(det["problems"])
                        + " (CONTRACT: --seed and --eval-salt must control ALL randomness)")
    return {"ok": not problems, "error": "; ".join(problems), "mutation_results": muts, "control_outputs": controls,
            "determinism": {k: v for k, v in det.items() if k != "problems"}, "results": res}


def determinism_block(a: dict, b: dict, plan: dict) -> dict:
    """Pure. The Seal-2 determinism record for two smoke runs of the same seed + salt (sealkit.determinism)."""
    keep = ("seed", "arm", "metrics")
    a2, b2 = {k: a.get(k) for k in keep}, {k: b.get(k) for k in keep}
    got = determinism.classify(a2, b2, seal1_tolerance(plan), determinism.decision_metrics(plan),
                               allow_exact=determinism.exact_allowed(plan))
    return {"class": got["class"], "measured_at": "smoke scale, same seed and salt, run twice in the check image"
                                                  + ("" if determinism.exact_allowed(plan) else " (CPU mode; GPU "
                                                     "projects are capped at class tolerance)"),
            "metrics_sha256": got["metrics_sha256"], "abs_diff": got["abs_diff"], "a": a2, "b": b2,
            "env": a.get("env"), "problems": got["problems"]}


@DBOS.step(retries_allowed=True, max_attempts=4, interval_seconds=20, backoff_rate=2)
def step_seal2(pid: str, h: dict, chk: dict, plan: dict) -> dict:
    _stage(pid, "SEAL-2")
    s1 = _seal_doc(pid, "seal-1")
    image = S.gpu_image if plan["compute"]["kind"] == "gpu" else cpu_run_image()
    doc = {"kind": "seal-2", "project_id": pid, "seal1_commitment": s1["_commitment"], "harness_tree": h["tree"],
           "image_digest": image, "harness_sha256": {"harness.tar.gz": h["harness_sha"]},
           "control_outputs": chk["control_outputs"], "mutation_results": chk["mutation_results"],
           "check_image": check_image(plan), "runner_sha256": compute.RUNNER_SHA256, "harness_files": h["files"]}
    if beacon.uses_beacon(s1):  # schema v2: the determinism class is sealed with the instrument, and (review F1)
        # the drand round that will decide the salt is fixed INSIDE the document, before it is committed/stamped
        doc |= {"schema_version": 2, "determinism": chk["determinism"],
                "beacon_round": beacon.round_for_seal2(int(time.time()), s1["eval_salt_rule"])}
    validate_seal2(doc, _clean(s1), s1["_commitment"])
    return integrity.seal(pid, "seal-2", doc)


# ------------------------------------------------------------------ beacon (schema v2 eval salt)
BEACON_RETRY_S = 120
BEACON_TRIES = 720  # 24 h of retries after the round is due; the round is fixed, so waiting changes nothing


REKOR_RETRY_S = 15
REKOR_TRIES = 40        # Seal-2: bounded by the round deadline anyway ("late")
REKOR_SEAL1_TRIES = 720  # Seal-1: no deadline; 24 h of 2-minute retries, then stop (never build unlogged)
REKOR_SEAL1_RETRY_S = 120


def _seal2_gen_times(pid: str) -> dict[str, str]:
    """genTime of EVERY RFC 3161 reply stored for seal-2 (review F1: all of them, listed or not)."""
    from sealkit.timestamps import rfc3161_inspect
    out = {}
    for name in integrity.TSA_NAMES:
        tsr = objstore.load_artefact(pid, f"ledger/seal-2.{name}.tsr")
        if tsr is not None:
            out[name] = rfc3161_inspect(tsr)["gen_time"]
    return out


def _rekor_record(pid: str, stage: str) -> dict | None:
    raw = objstore.load_artefact(pid, f"ledger/{stage}.rekor.json")
    return json.loads(raw) if raw is not None else None


class ChainBusy(RuntimeError):
    pass


def _log_and_publish(pid: str, stage: str, stmt: bytes) -> dict:
    """Submit `stmt` under the operator key (a retry of identical bytes gets HTTP 409 = the SAME entry),
    then publish its record AND its index file in ONE ledger commit (fourth review #7). Only an entry that
    verifies offline and is signed by the operator key over exactly `stmt` is ever saved or published
    (fourth review #4). Returns {"ok", "rec"|"error"}."""
    raw = objstore.load_artefact(pid, f"ledger/{stage}.rekor.json")
    if raw is None:
        priv, pub = _operator_key()
        try:
            (uuid, entry), = rekor.submit(rekor.proposed_entry(stmt, priv)).items()
        except Exception as e:  # noqa: BLE001 - Rekor down/slow: nothing published; retried later
            return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:300]}"}
        probs = rekor.verify_entry(uuid, entry) + rekor.statement_problems(entry, stmt, pub)
        if probs:  # not a valid entry of the pinned log: it cannot hide a seal, and is never indexed
            return {"ok": False, "error": "Rekor returned an entry that does not verify: " + "; ".join(probs)}
        raw = (json.dumps({"uuid": uuid, "entry": entry, "statement": stmt.decode()}, indent=1, sort_keys=True)
               + "\n").encode()
        objstore.save_artefact(pid, f"ledger/{stage}.rekor.json", raw, "application/json")
    rec = json.loads(raw)
    signer = rekor.operator_key(rekor._signer_sha(rec["entry"]) or "")  # final review: re-verify a stored record
    if rec.get("statement") != stmt.decode() or signer is None or rekor.verify_entry(rec["uuid"], rec["entry"]) \
            or rekor.statement_problems(rec["entry"], stmt, signer["public_key_pem"]):
        return {"ok": False, "error": f"stored Rekor record for {pid} {stage} does not verify; not publishing it"}
    path = f"projects/{pid}/{stage}.rekor.json"
    sha = ledger_push.commit_files({path: raw, rekor.index_path(rekor.statement_sha256(stmt)): rekor.index_file(path, rec)},
                                   f"{stage} rekor {pid}")
    return {"ok": True, "rec": rec, "ledger_commit": sha}


def _chain_statement(pid: str, stage: str, commitment: str, rnd: int | None, allocate: bool = True) -> bytes | None:
    """Fourth review #6: this project's statement for `stage`, as the next link of the operator chain
    (studio.operator_chain: seq is the primary key, so concurrent allocations cannot share a link). A new
    link is allocated only after the previous one is published (if its owner crashed, it is published
    here first), so the published chain never has a gap. None when not yet allocated and allocate=False."""
    q = "SELECT statement FROM studio.operator_chain WHERE project_id=%s AND stage=%s"
    row = db.q1(q, pid, stage)
    if row or not allocate:
        return row["statement"].encode() if row else None
    for _ in range(20):
        last = db.q1("SELECT seq, stmt_sha256, statement, project_id, stage FROM studio.operator_chain "
                     "ORDER BY seq DESC LIMIT 1")
        if last:  # final review #3: always (idempotently) log + publish the previous link before the next one -
            # "published" is decided by the ledger commit succeeding, not by a local artefact
            r = _log_and_publish(last["project_id"], last["stage"], last["statement"].encode())
            if not r["ok"]:
                raise ChainBusy(f"previous chain link {last['seq']} not yet logged: {r['error']}")
        seq, prev = (last["seq"] + 1, last["stmt_sha256"]) if last else (0, rekor.GENESIS_PREV)
        stmt = rekor.statement(stage, pid, commitment, rnd, seq=seq, prev=prev)
        db.q("""INSERT INTO studio.operator_chain(seq, stmt_sha256, statement, project_id, stage)
                VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
             seq, rekor.statement_sha256(stmt), stmt.decode(), pid, stage)
        row = db.q1(q, pid, stage)
        if row:
            return row["statement"].encode()
    raise ChainBusy("operator chain contended")


@DBOS.step(retries_allowed=True, max_attempts=4, interval_seconds=20, backoff_rate=2)
def step_rekor_log(pid: str, stage: str) -> dict:
    """Log this project's <stage> statement (one link of the operator chain) under the operator key in Rekor
    and publish record + index file (reviews 2-4). Seal-2 must be signed by the key Seal-1 named and logged
    before its round. If an entry exists (even a late one, e.g. after a crash) it is resubmitted (409 =
    the same entry) and PUBLISHED before "late" is returned (fourth review #3), so no orphan is left."""
    sd = _seal_doc(pid, stage)
    s1 = sd if stage == "seal-1" else _seal_doc(pid, "seal-1")
    named = s1["rekor_log"]["operator_key_sha256"]
    rnd = sd.get("beacon_round") if stage == "seal-2" else None
    late = rnd is not None and time.time() >= beacon.round_time(rnd) - beacon.DELAY_S
    _, pub = _operator_key()
    if rekor.key_sha256(pub) != named:  # third review #2/#6: Seal-2 is signed by the key Seal-1 named
        return {"ok": False, "late": True, "error": "the operator key rotated since this project's Seal-1 "
                                                     "(drain projects before rotating)"}
    try:
        stmt = _chain_statement(pid, stage, sd["_commitment"], rnd, allocate=not late)
    except ChainBusy as e:
        return {"ok": False, "late": late, "error": str(e)}
    if stmt is None:  # late and never allocated: nothing was ever logged, so nothing can be orphaned
        return {"ok": False, "late": True, "error": f"past the deadline for drand round {rnd}"}
    r = _log_and_publish(pid, stage, stmt)
    if not r["ok"]:
        return {"ok": False, "late": late, "error": r["error"]}
    rec = r["rec"]
    if rnd is not None and not int(rec["entry"]["integratedTime"]) + beacon.DELAY_S < beacon.round_time(rnd):
        return {"ok": False, "late": True, "error": f"Rekor integrated Seal-2 too late for round {rnd}"}
    db.event(pid, "seal", f"{stage} logged in Rekor under the operator key (chain seq {json.loads(stmt)['seq']}, entry "
             f"{rec['uuid'][-16:]}), ledger commit {r['ledger_commit'][:10]}", stage=stage.upper(),
             data={"uuid": rec["uuid"], "integrated_time": rec["entry"]["integratedTime"]})
    return {"ok": True, "uuid": rec["uuid"], "integrated_time": int(rec["entry"]["integratedTime"])}


@DBOS.step(retries_allowed=True, max_attempts=4, interval_seconds=20, backoff_rate=2)
def step_beacon_target(pid: str) -> dict:
    """The round Seal-2 names, the public timing evidence for it, and how long until it exists. A step, so
    the wall-clock read is recorded and a replay sleeps on the same value. {"fatal": ...} when Seal-2 was
    stamped or logged too late for its own round (it could never verify)."""
    s1, s2 = _seal_doc(pid, "seal-1"), _seal_doc(pid, "seal-2")
    rule, rnd = s1["eval_salt_rule"], s2["beacon_round"]
    rk, rk1 = _rekor_record(pid, "seal-2"), _rekor_record(pid, "seal-1")
    probs = beacon.timing_problems(rnd, _seal2_gen_times(pid), int(rk["entry"]["integratedTime"]) if rk else None, rule)
    if rk1 is None or not int(rk1["entry"]["integratedTime"]) < beacon.round_time(rnd, rule) - rule["delay_s"] - rule["margin_s"]:
        probs.append("the Seal-1 Rekor entry is missing or not before Seal-2 was created")
    if probs:
        return {"fatal": "; ".join(probs)}
    due = beacon.round_time(rnd, rule)
    wait = max(0, int(due - time.time()) + 5)
    db.event(pid, "info", f"Eval salt: drand round {rnd} (named in Seal-2), due in {wait} s", stage="SEAL-2",
             data={"round": rnd, "due": due})
    return {"round": rnd, "due": due, "wait_s": wait}


@DBOS.step(retries_allowed=True, max_attempts=4, interval_seconds=20, backoff_rate=2)
def step_beacon(pid: str, target: dict) -> dict:
    """Fetch + verify the round, derive the salt, store it for the runs, and commit the `beacon` stage
    (timestamped + ledgered like every seal). Idempotent: a stored beacon seal is returned as is.
    {"ok": False} = the round is not available/verifiable yet (the workflow sleeps and retries)."""
    done = _seal_doc(pid, "beacon")
    if done is None:
        s2 = _seal_doc(pid, "seal-2")
        if not beacon.bls_available():  # review F4: a broken image fails the project, never weakens the check
            raise RuntimeError("py_ecc missing from the core image: cannot verify the drand beacon")
        try:
            fetched = beacon.fetch_round(target["round"], require_bls=True)  # review F4: no relay-only fallback
        except beacon.BeaconError as e:
            return {"ok": False, "error": str(e)[:500]}
        rk = _rekor_record(pid, "seal-2")
        doc = beacon.beacon_doc(pid, _clean(s2), s2["_commitment"], _seal2_gen_times(pid),
                                int(rk["entry"]["integratedTime"]), fetched)
        db.q("INSERT INTO studio.eval_salts(project_id, salt) VALUES (%s,%s) ON CONFLICT DO NOTHING",
             pid, doc["eval_salt"])
        if _eval_salt(pid) != doc["eval_salt"]:
            raise integrity.IntegrityError(f"{pid}: a different eval salt is already stored")
        done = integrity.seal(pid, "beacon", doc)
    if _eval_salt(pid) != done["eval_salt"]:
        raise integrity.IntegrityError(f"{pid}: stored eval salt differs from the sealed beacon record")
    return {"ok": True, "round": done["drand"]["round"], "commitment": done["_commitment"]}


# ------------------------------------------------------------------ run
def _attempts(pid: str) -> list[dict]:
    rows = db.q("""SELECT l.seed, l.attempt, l.provider_job_id, o.outcome, o.infra_evidence, o.result_sha256,
                          l.at AS launched_at, o.at AS ended_at
                   FROM studio.launch_log l LEFT JOIN studio.launch_log o
                     ON o.project_id=l.project_id AND o.seed=l.seed AND o.attempt=l.attempt AND o.event='outcome'
                   WHERE l.project_id=%s AND l.event='launch' ORDER BY l.seed, l.attempt""", pid)
    return [{**r, "launched_at": str(r["launched_at"]), "ended_at": str(r["ended_at"]) if r["ended_at"] else None}
            for r in rows]


def run_spec(pid: str, h: dict, s1: dict, s2: dict, comp: dict, seed: int, attempt: int) -> dict:
    """Deterministic for (project, seed, attempt): object keys are the same on every call (presigned URLs
    are re-minted), so a restarted workflow or the sweep can settle a run it did not launch."""
    arm = arm_for_seed(s1, seed) or "main"
    return compute.job_spec(pid, harness_key=h["harness_key"], harness_sha=h["harness_sha"], harness_tree=h["tree"],
                            image_digest=s2["image_digest"], seed=seed, attempt=attempt, scale="full", mutation="none",
                            arm=arm, timeout_s=int(comp["timeout_hours"] * 3600), tag="run", eval_salt=_eval_salt(pid))


@DBOS.step()
def step_launch(pid: str, seed: int, h: dict, plan: dict) -> dict:
    """Gate check (sealkit) + dispatch + append-only launch log. Idempotent (H7): a launch row without an
    outcome means this seed is already running, and the existing run is returned. Raises compute.Refused
    to wait."""
    s1, s2 = _seal_doc(pid, "seal-1"), _seal_doc(pid, "seal-2")
    comp = plan["compute"]
    prior = _attempts(pid)
    mine = [a for a in prior if a["seed"] == seed]
    if mine and mine[-1]["outcome"] is None:  # replay after a crash: re-attach to the live run
        a = mine[-1]
        lease = int(a["provider_job_id"].split(":", 1)[1]) if str(a["provider_job_id"]).startswith("lease:") else None
        name = compute.cpu_job_name(pid, "run", seed, a["attempt"])
        return {"seed": seed, "attempt": a["attempt"], "name": name, "lease": lease}
    attempt = len(mine) + 1
    manifest = {"harness_tree": h["tree"], "image_digest": s2["image_digest"], "seed": seed, "attempt": attempt}
    check_launch(manifest, _clean(s1), s2, prior)
    if s2.get("runner_sha256") and s2["runner_sha256"] != compute.RUNNER_SHA256:  # N-M2: runner is sealed too
        raise SealError("runner.py changed since Seal-2 (core redeployed with a different runner)")
    if beacon.uses_beacon(s1) and _seal_doc(pid, "beacon") is None:  # v2: the salt must come from the beacon
        raise SealError("no sealed beacon record: the evaluation salt does not exist yet")
    spec = run_spec(pid, h, s1, s2, comp, seed, attempt)
    name = compute.cpu_job_name(pid, "run", seed, attempt)
    lease = None
    if comp["kind"] == "gpu":
        lease = compute.dispatch_ibm(pid, name, spec, seed=seed, attempt=attempt)
    else:
        compute.dispatch_cpu(name, spec, project_id=pid, tag="run")
    db.q("""INSERT INTO studio.launch_log(project_id, seal2_commitment, seed, attempt, event, provider_job_id, prev_hash, row_hash)
            VALUES (%s,%s,%s,%s,'launch',%s,'','')""", pid, s2["_commitment"], seed, attempt, f"lease:{lease}" if lease else name)
    db.event(pid, "info", f"seed {seed} ({spec['arm']}) attempt {attempt} launched on {'IBM L40S spot' if lease else 'CPU worker'}",
             stage="RUN", data={"lease": lease, "job": name})
    return {"seed": seed, "attempt": attempt, "name": name, "lease": lease}  # N-L1: spec (salt, URLs) not stored


def recorded_outcome(pid: str, seed: int, attempt: int) -> str | None:
    r = db.q1("SELECT outcome FROM studio.launch_log WHERE project_id=%s AND seed=%s AND attempt=%s AND event='outcome'",
              pid, seed, attempt)
    return r["outcome"] if r else None


@DBOS.step(retries_allowed=True, max_attempts=8, interval_seconds=30, backoff_rate=2)
def step_poll(pid: str, run: dict, h: dict, plan: dict) -> dict:
    done = recorded_outcome(pid, run["seed"], run["attempt"])
    if done:  # the maintenance sweep settled it already
        return {"done": True, "outcome": done, "evidence": None, "already_recorded": True}
    spec = _spec_for(pid, run, h, plan)
    if run["lease"]:
        return compute.settle_gpu(run["lease"], spec)
    return compute.settle_cpu(run["name"], spec)


def _spec_for(pid: str, run: dict, h: dict, plan: dict) -> dict:
    return run_spec(pid, h, _seal_doc(pid, "seal-1"), _seal_doc(pid, "seal-2"), plan["compute"], run["seed"], run["attempt"])


def record_outcome(pid: str, seed: int, attempt: int, spec: dict, poll: dict) -> str:
    """Single writer of outcome rows (workflow AND sweep). Results are stored content-addressed and their
    sha256 goes into the hash-chained launch log (C1). Returns the outcome actually recorded."""
    done = recorded_outcome(pid, seed, attempt)
    if done:
        return done
    s2 = _seal_doc(pid, "seal-2")
    outcome, rsha = poll["outcome"], None
    if outcome in ("ok", "failed"):
        raw = compute.read_result_bytes(spec)
        if raw is None:
            syn = poll.get("synthetic_result") or {"status": "failed", "error": "no result file"}
            raw = json.dumps({"seed": seed, "attempt": attempt, "arm": spec["arm"], "mutation": "none", "scale": "full",
                              "harness_tree": spec["harness_tree"], "image_digest": spec["image_digest"],
                              "synthetic": True, **syn}, sort_keys=True).encode()
            outcome = "failed"
        art = objstore.save_artefact(pid, f"results/seed-{seed}-a{attempt}.json", raw, "application/json")
        rsha = art["sha256"]
    db.q("""INSERT INTO studio.launch_log(project_id, seal2_commitment, seed, attempt, event, outcome, infra_evidence,
                                          result_sha256, observed_image, prev_hash, row_hash)
            VALUES (%s,%s,%s,%s,'outcome',%s,%s,%s,%s,'','') ON CONFLICT DO NOTHING""",
         pid, s2["_commitment"], seed, attempt, outcome,
         json.dumps(poll["evidence"]) if poll.get("evidence") else None, rsha, poll.get("observed_image"))
    got = recorded_outcome(pid, seed, attempt)
    db.event(pid, "info" if got == "ok" else "warn", f"seed {seed} attempt {attempt}: {got}"
             + (f" (result {rsha[:12]})" if rsha else ""), stage="RUN")
    return got


@DBOS.step()
def step_outcome(pid: str, run: dict, poll: dict, h: dict, plan: dict) -> str:
    return record_outcome(pid, run["seed"], run["attempt"], _spec_for(pid, run, h, plan), poll)


# ------------------------------------------------------------------ decide
@DBOS.step(retries_allowed=True, max_attempts=4, interval_seconds=20, backoff_rate=2)
def step_decide(pid: str, h: dict) -> dict:
    _stage(pid, "DECIDE", "DECIDE: sealed decision script on content-addressed result files (no analyst agent)")
    try:  # H1.2: the seals in the DB must still reproduce the public commitments
        for st in ("seal-1", "seal-2") + (("beacon",) if beacon.uses_beacon(_seal_doc(pid, "seal-1")) else ()):
            integrity.verify_seal(pid, st)
    except integrity.IntegrityError as e:
        alerts.send(f"INTEGRITY FAILURE in {pid}: {e}", key=f"integrity:{pid}")
        return {"_stop": "INSTRUMENT_SUSPECT", "reason": f"integrity check failed before deciding: {e}"}
    s1, s2 = _seal_doc(pid, "seal-1"), _seal_doc(pid, "seal-2")
    attempts = _attempts(pid)
    logged = integrity.results_from_log(pid)
    with tempfile.TemporaryDirectory() as td:
        rd = Path(td) / "results"
        rd.mkdir()
        for seed, r in logged.items():
            data = objstore.load_artefact(pid, f"results/seed-{seed}-a{r['attempt']}.json")  # hash-checked
            if data is None:
                return {"_stop": "INSTRUMENT_SUSPECT", "reason": f"result for seed {seed} is missing from storage"}
            (rd / seed).mkdir()
            (rd / seed / "result.json").write_bytes(data)
        script = Path(td) / "decision.py"
        script.write_bytes(objstore.load_artefact(pid, "decision.py"))
        try:
            out = run_decision(script, _clean(s1), s2, rd, attempts, expected_sha={k: v["sha256"] for k, v in logged.items()})
        except SealError as e:  # returned, not raised: retried steps must not retry a deliberate stop
            return {"_stop": "INSTRUMENT_SUSPECT", "reason": f"the sealed decision script could not produce a verdict: {str(e)[:400]}"}
    art = _art_json(pid, "decision.json", out)
    head = db.q1("SELECT row_hash FROM studio.launch_log WHERE project_id=%s ORDER BY id DESC LIMIT 1", pid)
    integrity.seal(pid, "decision", {
        "kind": "decision", "project_id": pid, "seal1_commitment": s1["_commitment"], "seal2_commitment": s2["_commitment"],
        "results": logged, "decision_json_sha256": art["sha256"], "verdict": out["verdict"],
        "launch_log_head": head["row_hash"] if head else None})
    db.event(pid, "info", f"Mechanical verdict: {out['verdict']}", stage="DECIDE",
             data={"predictions": out.get("predictions"), "positive_control": out.get("positive_control")})
    return out


# ------------------------------------------------------------------ attack
def _numbered(h_files: dict[str, bytes], budget: int = 70000, strip: bool = False) -> str:
    code = []
    for name in sorted(h_files):
        if name.endswith((".py", ".md", ".sh", ".json", ".txt", ".yaml", ".yml", ".toml")):
            txt = h_files[name].decode(errors="replace")
            if strip and name.endswith(".py"):
                txt = calibration.strip_comments(txt)
            numbered = "\n".join(f"{i + 1:4d} {line}" for i, line in enumerate(txt.splitlines()))
            chunk = f"\n===== {name} =====\n{numbered}\n"
            if len(chunk) > budget:
                chunk = chunk[:budget] + "\n[truncated]\n"
            budget -= len(chunk)
            code.append(chunk)
            if budget <= 0:
                break
    return "".join(code)


def code_bundle(h_files: dict[str, bytes], plan: dict, strip: bool = False) -> str:
    """M6 blind code review: the build spec only - no claim, predictions, thresholds or results."""
    spec = _builder_spec(plan) if "predictions" in plan else plan
    return f"BUILD SPEC:\n{json.dumps(spec, indent=1)}\n\nHARNESS CODE:{_numbered(h_files, strip=strip)}"


def results_bundle(h_files: dict[str, bytes], plan: dict, extra: str) -> str:
    pre = {k: plan[k] for k in ("summary", "arms", "metrics", "predictions", "controls", "mutations", "compute") if k in plan}
    return f"SEALED PRE-REGISTRATION:\n{json.dumps(pre, indent=1)}\n\n{extra}\nHARNESS CODE:{_numbered(h_files)}"


@DBOS.step()
def step_attack(pid: str, h: dict, plan: dict, decision: dict) -> dict:
    if (done := _replayed(pid, "attack-summary.json")) is not None:
        return done
    _stage(pid, "ATTACK", "ATTACK: two reviewers from different providers - blind code review, then results review; "
                          "each calibrated on a rotating hidden-defect canary graded by file and line")
    files = gittree.files_from_tar(objstore.get(h["harness_key"]))
    attempts = _attempts(pid)
    data_tbl = []
    for seed, r in integrity.results_from_log(pid).items():
        b = objstore.load_artefact(pid, f"results/seed-{seed}-a{r['attempt']}.json")
        if b:
            d = json.loads(b)
            data_tbl.append({"seed": d.get("seed"), "arm": d.get("arm"), "status": d.get("status"), "metrics": d.get("metrics"),
                             "runtime_s": d.get("runtime_s"), "synthetic": d.get("synthetic", False)})
    chk = _load_json(pid, "checks-summary.json") or {}
    extra = (f"RAW PER-SEED RESULTS (no verdict given):\n{json.dumps(data_tbl, indent=1)}\n\nLAUNCH LOG:\n{json.dumps(attempts, indent=1, default=str)}\n"
             f"\nMECHANICAL CHECKS (smoke scale):\n{json.dumps(chk, indent=1)[:6000]}\n")
    out = {}
    for tag, model in (("a", S.model_attack_a), ("b", S.model_attack_b)):
        if (prev := _replayed(pid, f"attack-{tag}.json")) is not None:
            out[tag] = prev
            continue
        # each review is kept as soon as it exists, so a retry after a model outage re-asks only what failed
        code_rev = _replayed(pid, f"attack/{tag}-code.json")
        if code_rev is None:
            code_rev = roles.attack(pid, model, code_bundle(files, plan, strip=True), tag, phase="code")
            _art_json(pid, f"attack/{tag}-code.json", code_rev)
        res_rev = _replayed(pid, f"attack/{tag}-results.json")
        if res_rev is None:
            res_rev = roles.attack(pid, model, results_bundle(files, plan, extra), f"{tag}-results", phase="results")
            _art_json(pid, f"attack/{tag}-results.json", res_rev)
        canary = calibration.pick(pid, tag)
        cal = roles.attack(pid, model, code_bundle(canary["files"], canary["plan"], strip=True), f"{tag}-calibration", phase="code")
        grade = calibration.grade(cal, canary["truth"])
        if not db.q1("SELECT 1 FROM studio.calibration WHERE project_id=%s AND tag=%s", pid, tag):
            db.q("INSERT INTO studio.calibration(project_id, tag, model, canary, passed, reason) VALUES (%s,%s,%s,%s,%s,%s)",
                 pid, tag, model, canary["name"], grade["passed"], grade["reason"][:500])
        rev = {"model": model, "code_review": code_rev, "results_review": res_rev, "calibrated": grade["passed"],
               "calibration": {"canary": canary["name"], **grade, "overall": cal.get("overall"),
                               "n_findings": len(cal.get("findings", []))}}
        rev["overall"] = max((code_rev.get("overall", "sound"), res_rev.get("overall", "sound")),
                             key=lambda o: {"sound": 0, "concerns": 1, "broken": 2}.get(o, 1))
        rev["findings"] = ([{**f, "phase": "code"} for f in code_rev.get("findings", [])]
                           + [{**f, "phase": "results"} for f in res_rev.get("findings", [])])
        out[tag] = rev
        _art_json(pid, f"attack-{tag}.json", rev)
        db.event(pid, "info", f"Reviewer {tag} ({model}): {rev['overall']}, {len(rev['findings'])} finding(s); calibration "
                 f"{'PASSED' if grade['passed'] else 'FAILED'} on canary {canary['name']} ({grade['reason'][:120]})",
                 stage="ATTACK", actor=f"agent:attacker-{tag}")
    crit = {t: [f for f in r["findings"] if f.get("severity") == "critical"] for t, r in out.items()}
    calibrated = [t for t, r in out.items() if r["calibrated"]]
    flagged = [t for t in calibrated if crit[t] or out[t]["overall"] == "broken"]
    verdict, qualifier = decision["verdict"], None
    if len(flagged) >= 2:
        verdict, note = "INSTRUMENT_SUSPECT", "both calibrated reviewers found critical defects"
    elif len(flagged) == 1:
        qualifier = "CONTESTED"
        note = f"CONTESTED: calibrated reviewer {flagged[0]} reported a critical defect; the other did not"
    elif len(calibrated) < 2:  # review 2 N-L6: one calibrated reviewer is not two independent reviews
        qualifier = "CONTESTED"
        note = ("CONTESTED: no reviewer passed calibration, so the result is unreviewed" if not calibrated else
                f"CONTESTED: only reviewer {calibrated[0]} passed calibration; the result has one independent review")
    else:
        note = "no critical defects from calibrated reviewers"
    summary = {"verdict_before": decision["verdict"], "verdict_after": verdict, "qualifier": qualifier, "note": note,
               "calibrated": calibrated, "critical": {t: [f["title"] for f in v] for t, v in crit.items()}}
    _art_json(pid, "attack-summary.json", summary)
    db.event(pid, "info" if verdict == decision["verdict"] and not qualifier else "warn", f"Review outcome: {note}",
             stage="ATTACK", data=summary)
    return summary


# ------------------------------------------------------------------ report
@DBOS.step(retries_allowed=True, max_attempts=4, interval_seconds=20, backoff_rate=2)
def step_final_seal(pid: str, verdict: str, reason: str, qualifier: str | None) -> dict:
    """H6/C1: EVERY project, published or not, commits its final verdict to the ledger. The launch-log
    rows are committed by hash only (M11): details are revealed at publication."""
    p = db.project(pid)
    seals = {st: _seal_doc(pid, st) for st in ("seal-1", "seal-2", "beacon", "decision")}
    dec = _load_json(pid, "decision.json") or {}
    att = db.q1("SELECT sha256 FROM studio.artefacts WHERE project_id=%s AND name='attack-summary.json'", pid)
    rows = integrity.project_log(pid)
    doc = {"kind": "final", "project_id": pid, "verdict": verdict, "mechanical_verdict": dec.get("verdict"),
           "qualifier": qualifier, "stop_reason": reason or None,
           "commitments": {st: (d["_commitment"] if d else None) for st, d in seals.items()},
           "attack_summary_sha256": att["sha256"] if att else None,
           "family_id": p["family_id"], "family_members": integrity.family_members(p["family_id"], exclude=pid),
           "launch_log": {"rows": len(rows), "row_hashes": [r["row_hash"] for r in rows]}}
    return integrity.seal(pid, "final", doc)


@DBOS.step()
def step_report(pid: str, verdict: str, reason: str = "", plain: bool = False) -> dict:
    _stage(pid, "REPORT")
    p = db.project(pid)
    fin = _seal_doc(pid, "final")
    seals = db.q("""SELECT s.stage, s.commitment, sp.ledger_commit, s.record FROM studio.seals s
                    JOIN studio.seal_pushes sp USING (project_id, stage) WHERE s.project_id=%s ORDER BY s.stage""", pid)
    material = {"project": {k: p[k] for k in ("id", "title", "hypothesis", "visibility", "mode")}, "final_verdict": verdict,
                "qualifier": fin.get("qualifier") if fin else None, "stop_reason": reason,
                "ledger": f"https://github.com/{S.ledger_repo}/tree/{S.ledger_branch}/projects/{pid}",
                "seals": [{"stage": s["stage"], "commitment": s["commitment"], "ledger_commit": s["ledger_commit"],
                           "proofs": s["record"].get("proofs")} for s in seals],
                "related_projects_same_family": integrity.family_members(p["family_id"], exclude=pid)}
    for name in ("frame.json", "family-check.json", "prior-work.json", "plan.json", "plan-review.json", "findings.json",
                 "recommendation.json", "decision.json",
                 "attack-summary.json", "attack-a.json", "attack-b.json"):
        v = _load_json(pid, name)
        if v is not None:
            material[name] = v
    material["attempts"] = _attempts(pid)
    material["spend"] = {"llm_usd": db.project_spend(pid, "llm"), "gpu_usd": db.project_spend(pid, "gpu")}
    prev = objstore.load_artefact(pid, "REPORT.md")
    if prev is not None:  # N-H3: replay after a crash - reuse the saved report
        text, meta = prev.decode(), (_replayed(pid, "report-meta.json") or {})
    elif plain:  # the reporter model stayed unavailable: a mechanical report, no model involved
        text, meta = _plain_report(material, verdict, reason), {"title": p["title"], "summary": f"Verdict: {verdict}"}
        _art_json(pid, "report-meta.json", meta)
        objstore.save_artefact(pid, "REPORT.md", text.encode(), "text/markdown")
        db.event(pid, "warn", "Report written without the reporter model (it stayed unavailable); "
                 "it lists the sealed facts only.", stage="REPORT")
    else:
        text, meta = roles.report(pid, json.dumps(material, indent=1, default=str)[:120000])
        if "**Verdict" in text and verdict not in text.split("**Verdict", 1)[1][:200]:
            text = text.replace("**Verdict", f"**Verdict (mechanical): {verdict}**\n\n**Verdict", 1)
        _art_json(pid, "report-meta.json", meta)
        objstore.save_artefact(pid, "REPORT.md", text.encode(), "text/markdown")
    db.set_project(pid, verdict=verdict, status="done", stage="REPORT")
    if p["visibility"] == "public":
        db.q("""INSERT INTO studio.posts(project_id, title, summary, body_md) VALUES (%s,%s,%s,%s)
                ON CONFLICT (project_id) DO UPDATE SET title=EXCLUDED.title, summary=EXCLUDED.summary,
                body_md=EXCLUDED.body_md, status='draft', updated_at=now()""",
             pid, meta.get("title", p["title"]), meta.get("summary", ""), text)
        db.event(pid, "info", "Draft post created; publishing needs owner approval"
                 + (" and a recorded resolution of the CONTESTED review." if fin and fin.get("qualifier") == "CONTESTED" else "."),
                 stage="REPORT")
    db.event(pid, "info", f"Done. Verdict: {verdict}" + (f" ({fin['qualifier']})" if fin and fin.get("qualifier") else ""),
             stage="REPORT", data={"spend": material["spend"]})
    return {"verdict": verdict}


def _plain_report(material: dict, verdict: str, reason: str) -> str:
    q = material.get("qualifier")
    lines = [f"# {material['project'].get('title') or material['project']['id']}", "",
             f"**Verdict: {verdict}**" + (f" ({q})" if q else ""), ""]
    if reason:
        lines += [f"Stop reason: {reason}", ""]
    plan = material.get("plan.json") or {}
    if plan.get("summary"):
        lines += ["## Pre-registered test", "", str(plan["summary"]), ""]
    for pr in plan.get("predictions", []):
        lines.append(f"- {pr.get('statement') or pr.get('id')} ({pr.get('metric')} {pr.get('aggregate')} "
                     f"{pr.get('op')} {pr.get('threshold')})")
    dec = material.get("decision.json")
    if dec:
        lines += ["", "## Decision", "", "```json", json.dumps(dec, indent=1, default=str)[:6000], "```"]
    lines += ["", "## Seals", ""] + [f"- {x['stage']}: `{x['commitment']}` (ledger {x['ledger_commit']})"
                                     for x in material.get("seals", [])]
    lines += ["", f"Ledger: {material.get('ledger')}", "",
              "_Written mechanically because the reporter model was unavailable; no interpretation added._"]
    return "\n".join(lines) + "\n"


@DBOS.step()
def step_model_wait(pid: str, stage: str, err: str, wait_s: int, n: int) -> None:
    db.event(pid, "warn", f"Model unavailable at {stage} ({err[:200]}); retry {n} in {wait_s // 60} min. "
             "Nothing is lost: the project resumes where it stopped.", stage=stage)


@DBOS.step()
def step_park(pid: str, stage: str, err: str) -> None:
    db.set_project(pid, status="paused")
    db.event(pid, "error", f"Paused at {stage}: the model stayed unavailable after automatic retries ({err[:200]}). "
             "Press Resume on the project page once the model gateway is healthy.", stage=stage)
    alerts.send(f"ArchLab project {pid} paused at {stage}: model unavailable ({err[:200]}). Resume it from the "
                "project page once the gateway is healthy.", key=f"paused:{pid}:{stage}", force=True)


@DBOS.step()
def step_unpark(pid: str, stage: str, msg: dict) -> None:
    db.set_project(pid, status="running")
    db.event(pid, "audit", f"Resumed at {stage} by {msg.get('actor')}", stage=stage, actor=msg.get("actor"))


@DBOS.step()
def step_attack_unreviewed(pid: str, decision: dict, err: str) -> dict:
    if (done := _replayed(pid, "attack-summary.json")) is not None:
        return done
    note = f"CONTESTED: no independent review - the reviewer models stayed unavailable ({err[:160]})"
    summary = {"verdict_before": decision["verdict"], "verdict_after": decision["verdict"], "qualifier": "CONTESTED",
               "note": note, "calibrated": [], "critical": {}}
    _art_json(pid, "attack-summary.json", summary)
    db.event(pid, "warn", f"Review outcome: {note}", stage="ATTACK", data=summary)
    return summary


class _ModelGaveUp(Exception):
    pass


MODEL_RETRY_WAITS = (600, 1800)  # durable back-off (s) after a step's own model retries and fallback failed
PARK_DAYS = 7


def _model_step(pid: str, stage: str, fn, *args, park: bool = True, give_up_on_expiry: bool = False):
    """Run a model-backed step. llm.ModelUnavailable (gateway down, every tier failed) is never a reason
    to seal ERROR: back off durably and retry; then either raise _ModelGaveUp (caller has a fallback)
    or park the project as `paused` until the owner presses Resume (Stop after PARK_DAYS)."""
    n = 0
    while True:
        try:
            return fn(*args)
        except llm.ModelUnavailable as e:
            if n < len(MODEL_RETRY_WAITS):
                step_model_wait(pid, stage, str(e), MODEL_RETRY_WAITS[n], n + 1)
                DBOS.sleep(MODEL_RETRY_WAITS[n])
                n += 1
                continue
            if not park:
                raise _ModelGaveUp(str(e)) from None
            step_park(pid, stage, str(e))
            msg, days = None, 0
            while msg is None:
                msg = DBOS.recv("resume", timeout_seconds=24 * 3600)
                days += 1
                if msg is None and days >= PARK_DAYS:
                    if give_up_on_expiry:
                        raise _ModelGaveUp(f"not resumed within {PARK_DAYS} days: {e}") from None
                    raise Stop("STOPPED", f"model unavailable at {stage}; not resumed within {PARK_DAYS} days") from None
            step_unpark(pid, stage, msg)
            n = 0


@DBOS.step()
def step_fail(pid: str, verdict: str, reason: str) -> None:
    db.event(pid, "error" if verdict == "ERROR" else "warn", f"Stopped: {reason}", stage=db.project(pid)["stage"])
    if verdict == "ERROR":
        alerts.send(f"ArchLab project {pid} hit ERROR: {reason[:300]}", key=f"wf-error:{pid}")


@DBOS.step()
def step_cleanup(pid: str) -> dict:
    """H7.3: whatever way the workflow ends, no lease or job of this project keeps running."""
    ended, deleted = [], []
    for lease in db.q("SELECT id FROM studio.gpu_leases WHERE project_id=%s AND ended_at IS NULL", pid):
        try:
            compute.finish_lease(lease["id"], "workflow_exit")
            ended.append(lease["id"])
        except Exception as e:  # noqa: BLE001
            alerts.send(f"cleanup could not end lease {lease['id']} of {pid}: {e}", key=f"cleanup:{lease['id']}")
    for j in k8s.list_jobs(f"archlab.thebot.club/project={pid}"):
        st = j.get("status", {})
        if not st.get("succeeded") and not st.get("failed"):
            k8s.delete_job(j["metadata"]["name"])
            deleted.append(j["metadata"]["name"])
    if ended or deleted:
        db.event(pid, "warn", f"cleanup: ended leases {ended}, deleted jobs {deleted}", stage="REPORT")
    return {"leases": ended, "jobs": deleted}


# ------------------------------------------------------------------ workflow
@DBOS.workflow()
def project_workflow(pid: str) -> str:
    plan = None
    try:
        fr = _model_step(pid, "FRAME", step_frame, pid)
        sc = _model_step(pid, "SCOUT", step_scout, pid, fr)
        if sc.get("overlap") == "KNOWN" and not db.project(pid)["mode"].startswith(("replay:", "fixture:")):
            raise Stop("KNOWN", "prior work already settles this claim (see prior-work.json)")
        fixed_design = db.project(pid)["mode"].startswith(("fixture:", "replay:"))  # no redesign: archived/fixed plans
        # P1: the platform decides the next design step (progress-based loop + advisor); the owner decides spend.
        # prev: (round, plan, loop decision) of the last reviewed round. A gate cycle runs from one gate
        # opening (or the start) to the next; the advisor may send the design back at most once per cycle.
        rnd, fb, prev = 0, "", None
        cycle, cycle_start, advised = 0, 1, 0
        base = step_design_spend_mark(pid, cycle_start)
        while True:
            rnd += 1
            if rnd > MAX_DESIGN_ROUNDS:
                step_finalize_design(pid, rnd - 1)
                raise Stop("INCONCLUSIVE", f"no approvable design after {MAX_DESIGN_ROUNDS} design rounds")
            rec, stop_reason = None, ""
            try:  # a redesign that cannot reach a model falls back to the last complete round at the gate
                plan = _model_step(pid, "DESIGN", step_design, pid, fr, sc, rnd, fb, park=prev is None)
            except _ModelGaveUp as e:
                rnd, plan, d = prev
                stop_reason = "the redesign could not reach a model"
                db_event(pid, "warn", f"Redesign failed: the model stayed unavailable ({str(e)[:160]}). The gate "
                                      f"shows design round {rnd} again; Revise to retry the redesign.", "DESIGN")
            else:
                step_plan_review(pid, plan, rnd)
                d = step_loop_decide(pid, rnd, cycle_start, fixed_design, base)
                prev = (rnd, plan, d)
                stop_reason = d["reason"]
                if d["action"] == "redesign":
                    fb = d["feedback"]
                    continue
                if d["action"] == "advise":
                    rec = _recommend(pid, rnd)
                    if rec.get("action") == "revise" and advised == 0 and not fixed_design and rnd < MAX_DESIGN_ROUNDS:
                        advised += 1
                        fb = step_advisor_revise(pid, rnd, rec, d["feedback"])
                        continue
            if rec is None:
                rec = _recommend(pid, rnd)
            cycle += 1
            if step_auto_approve(pid, rnd, plan, rec):
                msg = {"decision": "approve", "actor": "policy:auto-cpu", "note": "", "round": rnd}
            else:
                step_gate_open(pid, plan, d["n_blocking"], d["review_missing"], rec, stop_reason, cycle)
                msg, days = None, 0
                while msg is None:
                    msg = DBOS.recv("gate", timeout_seconds=24 * 3600)
                    if msg is not None and msg.get("round") is not None and msg["round"] != rnd:
                        step_gate_stale(pid, msg, rnd)  # a decision about another design round: keep waiting
                        msg = None
                        continue
                    days += 1
                    if msg is None and days >= 7:  # review 2 N-L5: don't hold a queue slot forever
                        step_finalize_design(pid, rnd)
                        raise Stop("STOPPED", "no gate decision within 7 days")
            step_gate_record(pid, msg, rec)
            if msg["decision"] == "revise" and not fixed_design and rnd < MAX_DESIGN_ROUNDS:
                cycle_start, advised = rnd + 1, 0  # the owner's direction starts a fresh loop (and spend cap)
                base = step_design_spend_mark(pid, cycle_start)
                fb = (f"The project owner sent the design back with this direction (binding):\n{msg.get('note')}"
                      + ("\n\n" + d["feedback"] if d.get("feedback") else ""))
                continue
            step_finalize_design(pid, rnd)
            if msg["decision"] == "revise":
                raise Stop("STOPPED", f"revise requested by {msg['actor']} but this design cannot be revised "
                                      f"(fixed fixture/replay design, or the {MAX_DESIGN_ROUNDS}-round limit)")
            if msg["decision"] != "approve":
                raise Stop("STOPPED", f"compute not approved by {msg['actor']}")
            break
        s1 = step_seal1(pid, plan)
        if beacon.uses_beacon(s1):  # second review #1: Seal-1 logged under the operator key before any code exists
            r1 = {"ok": False, "error": "not tried"}
            for _ in range(REKOR_SEAL1_TRIES):
                r1 = step_rekor_log(pid, "seal-1")
                if r1["ok"] or r1.get("late"):
                    break
                DBOS.sleep(REKOR_SEAL1_RETRY_S)
            if not r1["ok"]:
                raise Stop("STOPPED", f"Seal-1 could not be logged in Rekor ({r1.get('error')}); nothing was built")
        h = chk = None
        feedback = ""
        for attempt in (1, 2):
            b = step_build_start(pid, plan, attempt, feedback)
            if b.get("job"):
                while step_job_status(b["job"]) == "running":
                    DBOS.sleep(30)
            hb = step_build_collect(pid, b, attempt)
            if not hb["ok"]:
                feedback = hb["error"]
                continue
            runs = step_check_start(pid, hb, plan, int(s1["seeds"]["start"]), attempt)
            for r in runs:
                while step_job_status(r["name"]) == "running":
                    DBOS.sleep(15)
            c = step_check_collect(pid, runs, plan)
            if c["ok"]:
                h, chk = hb, c
                break
            feedback = c["error"]
            db_event(pid, "warn", f"Mechanical check failed (attempt {attempt}): {c['error']}", "CHECK")
            if db.project(pid)["mode"].startswith("fixture:"):
                break
        if h is None:
            raise Stop("INSTRUMENT_SUSPECT", f"harness failed the mechanical checks: {feedback}")
        save_checks(pid, chk)
        step_seal2(pid, h, chk, plan)
        if beacon.uses_beacon(s1):  # phase C: the eval salt comes from the drand round Seal-2 names
            rk = {"ok": False, "error": "not tried"}
            for _ in range(REKOR_TRIES):  # review F2: Seal-2 logged once in Rekor before the round, or stop
                rk = step_rekor_log(pid, "seal-2")
                if rk["ok"] or rk.get("late"):
                    break
                DBOS.sleep(REKOR_RETRY_S)
            if not rk["ok"]:
                raise Stop("STOPPED", f"Seal-2 could not be logged in Rekor before its drand round "
                                      f"({rk.get('error')}); no run was launched")
            tgt = step_beacon_target(pid)
            if tgt.get("fatal"):
                raise Stop("STOPPED", f"Seal-2's public evidence does not precede its drand round ({tgt['fatal']}); "
                                      "no run was launched")
            if tgt["wait_s"] > 0:
                DBOS.sleep(tgt["wait_s"])  # durable: a restart sleeps only the remainder
            for _ in range(BEACON_TRIES):
                if step_beacon(pid, tgt)["ok"]:
                    break
                DBOS.sleep(BEACON_RETRY_S)
            else:
                raise Stop("STOPPED", f"drand round {tgt['round']} could not be fetched and verified within "
                                      f"{BEACON_TRIES * BEACON_RETRY_S // 3600} h; no run was launched")
        _stage_w(pid, "RUN")
        seeds = list(range(int(s1["seeds"]["start"]), int(s1["seeds"]["end"])))
        pending, active = list(seeds), []
        par = 3 if plan["compute"]["kind"] == "cpu" else S.ibm_max_concurrent
        while pending or active:
            while pending and len(active) < par:
                seed = pending[0]
                try:
                    active.append(step_launch(pid, seed, h, plan))
                    pending.pop(0)
                except compute.Refused as e:
                    db_event(pid, "warn", f"launch waiting: {e}", "RUN")
                    break
                except SealError as e:
                    db_event(pid, "error", f"seed {seed} refused by the seal gate: {e}", "RUN")
                    pending.pop(0)
            still = []
            for run in active:
                poll = step_poll(pid, run, h, plan)
                if not poll["done"]:
                    still.append(run)
                    continue
                outcome = step_outcome(pid, run, poll, h, plan)  # the DB's recorded outcome decides
                if outcome not in ("ok", "failed") and run["attempt"] < plan["max_attempts_per_seed"]:
                    pending.append(run["seed"])  # infra failure with evidence -> re-attempt (gate re-checks)
            active = still
            if pending or active:
                DBOS.sleep(60 if plan["compute"]["kind"] == "gpu" else 20)
        decision = step_decide(pid, h)
        if decision.get("_stop"):
            raise Stop(decision["_stop"], decision["reason"])
        try:
            summary = _model_step(pid, "ATTACK", step_attack, pid, h, plan, decision, give_up_on_expiry=True)
        except _ModelGaveUp as e:  # the experiment is done: keep its verdict, marked as unreviewed
            summary = step_attack_unreviewed(pid, decision, str(e))
        step_final_seal(pid, summary["verdict_after"], "", summary.get("qualifier"))
        step_cleanup(pid)
        return _report(pid, summary["verdict_after"])
    except Stop as s:
        step_fail(pid, s.verdict, s.reason)
        step_cleanup(pid)
        step_final_seal(pid, s.verdict, s.reason, None)
        return _report(pid, s.verdict, s.reason)
    except llm.BudgetExceeded as e:
        step_fail(pid, "STOPPED", str(e))
        step_cleanup(pid)
        step_final_seal(pid, "STOPPED", str(e), None)
        db_set(pid, status="stopped", verdict="STOPPED")
        return "STOPPED"
    except Exception as e:  # noqa: BLE001
        step_fail(pid, "ERROR", f"{type(e).__name__}: {e}")
        step_cleanup(pid)
        try:  # review 2 N-H3: a project that dies still commits a final record (verdict ERROR)
            step_final_seal(pid, "ERROR", f"{type(e).__name__}: {str(e)[:300]}", None)
        except Exception:  # noqa: BLE001
            pass
        db_set(pid, status="failed")
        raise


def _report(pid: str, verdict: str, reason: str = "") -> str:
    """After the final seal the verdict is fixed; a reporter outage must not turn it into ERROR."""
    try:
        return _model_step(pid, "REPORT", step_report, pid, verdict, reason, park=False)["verdict"]
    except (_ModelGaveUp, llm.BudgetExceeded):
        return step_report(pid, verdict, reason, True)["verdict"]


@DBOS.step()
def db_event(pid: str, kind: str, msg: str, stage: str) -> None:
    db.event(pid, kind, msg, stage=stage)


@DBOS.step()
def db_set(pid: str, **fields) -> None:
    db.set_project(pid, **fields)


@DBOS.step()
def _stage_w(pid: str, stage: str) -> None:
    _stage(pid, stage)


@DBOS.step()
def save_checks(pid: str, chk: dict) -> None:
    _art_json(pid, "checks-summary.json", {"mutation_results": chk["mutation_results"], "control_outputs": chk["control_outputs"],
                                           "determinism": chk.get("determinism")})
