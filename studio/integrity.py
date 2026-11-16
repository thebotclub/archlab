"""Post-seal integrity chain (architecture review 2026-11-11: C1, H1, H6, M6, M8, M11).

Every stage document is committed as sha256(salt32 || canonical(doc)), timestamped by two verified RFC 3161
TSAs + OpenTimestamps, and pushed to the public ledger. Stages:
  seal-1    pre-registration (before code exists)
  seal-2    the instrument (harness tree, image, control outputs, mutation results)
  beacon    (schema v2) the drand round chosen by rule after seal-2, and the eval salt derived from it
  decision  the mechanical verdict + sha256 of every result file + the decision.json hash
  final     verdict after review, qualifier, family, and this project's launch-log row hashes
Every project gets a `final` commitment, published or not, so un-published results can't vanish.
Publication REVEALS salts + docs + raw results so anyone can recompute everything (tools/verify.py).

Write order (M8): INSERT seals row -> save each proof as it is obtained -> deterministic commit.json ->
push ledger -> INSERT seal_pushes. A crash anywhere re-converges on retry: the stored commitment and proofs
are reused (never re-stamped) and an identical ledger file counts as success."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

from sealkit import commitment, timestamps
from sealkit.canonical import canonical

from . import db, ledger_push, objstore
from .config import S

STAGES = ("seal-1", "seal-2", "beacon", "decision", "final")  # beacon: schema v2 eval salt (sealkit.beacon)
TSA_NAMES = ("digicert", "sectigo", "freetsa")


class IntegrityError(RuntimeError):
    pass


# ---------------------------------------------------------------- sealing
def _proof_files(pid: str, stage: str) -> dict[str, bytes] | None:
    out = {}
    for n in ("commit.json", "digicert.tsr", "sectigo.tsr", "freetsa.tsr", "ots"):
        b = objstore.load_artefact(pid, f"ledger/{stage}.{n}")
        if b is not None:
            out[f"projects/{pid}/{stage}.{n}"] = b
    return out or None


def _commit_json(pid: str, stage: str, row: dict, tsrs: dict[str, bytes]) -> bytes:
    """Deterministic: built only from the stored seal row and the stored proof files, so a retry
    produces byte-identical bytes (review 2: M8)."""
    rec = {"project_id": pid, "stage": stage, "commitment": row["commitment"], "alg": "sha256(salt32||canonical_json)",
           "recorded_utc": row["record"]["recorded_utc"],
           "proofs": {n: {"file": f"{stage}.{n}.tsr", "gen_time": timestamps.rfc3161_inspect(t)["gen_time"]}
                      for n, t in sorted(tsrs.items())} | {"ots": {"file": f"{stage}.ots", "status": "pending-bitcoin"}}}
    return (json.dumps(rec, indent=2) + "\n").encode()


def seal(pid: str, stage: str, doc: dict) -> dict:
    """Commit + timestamp + ledger-push `doc` as `stage`. Idempotent and crash-safe; returns seal_doc().

    Order (M8): 1. INSERT the seals row (salt, doc, commitment) - the commitment is fixed from here on;
    2. obtain each missing proof and save it at once (proofs already saved are reused, never re-stamped);
    3. build commit.json deterministically from the row + proofs; 4. push; 5. INSERT seal_pushes."""
    if stage not in STAGES:
        raise ValueError(stage)
    row = db.q1("SELECT commitment, salt_hex, doc, record FROM studio.seals WHERE project_id=%s AND stage=%s", pid, stage)
    if row is None:
        c, salt = commitment.commit(doc)
        if commitment.commit(json.loads(json.dumps(doc)), salt)[0] != c:
            raise IntegrityError(f"{stage} doc does not round-trip through JSON")
        rec = {"recorded_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "alg": "sha256(salt32||canonical_json)"}
        db.q("""INSERT INTO studio.seals(project_id, stage, commitment, salt_hex, doc, record)
                VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
             pid, stage, c, salt.hex(), json.dumps(doc), json.dumps(rec))
        row = db.q1("SELECT commitment, salt_hex, doc, record FROM studio.seals WHERE project_id=%s AND stage=%s", pid, stage)
    c = row["commitment"]
    if not db.q1("SELECT 1 FROM studio.seal_pushes WHERE project_id=%s AND stage=%s", pid, stage):
        tsrs = {n: b for n in TSA_NAMES if (b := objstore.load_artefact(pid, f"ledger/{stage}.{n}.tsr")) is not None}
        if len(tsrs) < 2:
            todo = [t for t in timestamps.TSAS if t[0] not in tsrs]
            for n, t in timestamps.rfc3161_stamp(c, need=2 - len(tsrs), tsas=todo).items():
                objstore.save_artefact(pid, f"ledger/{stage}.{n}.tsr", t, "application/timestamp-reply")
                tsrs[n] = t
        if objstore.load_artefact(pid, f"ledger/{stage}.ots") is None:
            objstore.save_artefact(pid, f"ledger/{stage}.ots", timestamps.ots_stamp(c), "application/octet-stream")
        objstore.save_artefact(pid, f"ledger/{stage}.commit.json", _commit_json(pid, stage, row, tsrs), "application/json")
        files = _proof_files(pid, stage)
        sha = ledger_push.commit_files(files, f"{stage} {pid} {c[:16]}")
        db.q("INSERT INTO studio.seal_pushes(project_id, stage, ledger_commit) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
             pid, stage, sha)
        db.event(pid, "seal", f"{stage} sealed: commitment {c[:16]}… timestamped (2 verified TSAs + "
                 f"OpenTimestamps), ledger commit {sha[:10]}", stage=stage.upper(),
                 data={"commitment": c, "ledger_commit": sha})
    return seal_doc(pid, stage)


def seal_doc(pid: str, stage: str) -> dict | None:
    """The sealed doc, only once it is on the ledger (sealed_at = push time)."""
    r = db.q1("""SELECT s.doc, s.commitment, p.at AS pushed_at, p.ledger_commit FROM studio.seals s
                 JOIN studio.seal_pushes p USING (project_id, stage) WHERE s.project_id=%s AND s.stage=%s""", pid, stage)
    if not r:
        return None
    d = dict(r["doc"])
    d["_commitment"], d["_ledger_commit"], d["sealed_at"] = r["commitment"], r["ledger_commit"], r["pushed_at"].isoformat()
    return d


def clean(d: dict) -> dict:
    return {k: v for k, v in d.items() if not k.startswith("_") and k != "sealed_at"}


def verify_seal(pid: str, stage: str) -> None:
    """H1.2: recompute sha256(salt || canonical(doc)) from the DB and require it to equal both the stored
    commitment and the commitment on the public ledger. Raises IntegrityError on any difference."""
    r = db.q1("SELECT commitment, salt_hex, doc FROM studio.seals WHERE project_id=%s AND stage=%s", pid, stage)
    if not r:
        raise IntegrityError(f"{pid}: no {stage}")
    if not commitment.verify_reveal(r["doc"], bytes.fromhex(r["salt_hex"]), r["commitment"]):
        raise IntegrityError(f"{pid} {stage}: stored doc/salt do not reproduce the stored commitment (DB tampered?)")
    pub = ledger_push.read_file(f"projects/{pid}/{stage}.commit.json")
    if pub is None or json.loads(pub).get("commitment") != r["commitment"]:
        raise IntegrityError(f"{pid} {stage}: commitment differs from the public ledger")


# ---------------------------------------------------------------- launch log
def project_log(pid: str) -> list[dict]:
    return db.q("""SELECT id, seed, attempt, event, outcome, infra_evidence, provider_job_id, at, prev_hash, row_hash,
                          result_sha256, observed_image, seal2_commitment
                   FROM studio.launch_log WHERE project_id=%s ORDER BY id""", pid)


def results_from_log(pid: str) -> dict[str, dict]:
    """seed -> {attempt, outcome, sha256} for the final outcome of every seed that produced a result file."""
    out = {}
    for r in project_log(pid):
        if r["event"] == "outcome" and r["outcome"] in ("ok", "failed") and r["result_sha256"]:
            out[str(r["seed"])] = {"attempt": r["attempt"], "outcome": r["outcome"], "sha256": r["result_sha256"]}
    return out


# ---------------------------------------------------------------- records
def final_record(pid: str) -> dict | None:
    d = seal_doc(pid, "final")
    return clean(d) if d else None


def _note(pid: str, kind: str, note: str, actor: str, extra: dict | None = None) -> str:
    at = datetime.now(timezone.utc)
    body = {"project_id": pid, "kind": kind, "note": note, "actor": actor, "at": at.isoformat(timespec="seconds"),
            **(extra or {})}
    raw = (json.dumps(body, indent=2, sort_keys=True) + "\n").encode()
    path = f"projects/{pid}/notes/{at:%Y%m%dT%H%M%SZ}-{kind}-{hashlib.sha256(raw).hexdigest()[:8]}.json"
    sha = ledger_push.commit_files({path: raw}, f"{kind} {pid}")
    db.q("INSERT INTO studio.resolutions(project_id, kind, note, actor, ledger_commit) VALUES (%s,%s,%s,%s,%s)",
         pid, kind, note, actor, sha)
    db.event(pid, "audit", f"{kind} by {actor} (ledger {sha[:10]}): {note[:300]}", actor=actor)
    return sha


def record_resolution(pid: str, note: str, actor: str) -> str:
    return _note(pid, "resolution", note, actor)


def annotate(pid: str, note: str, actor: str) -> str:
    """H1.3: operator notes go through here (ledgered), never straight into studio.events."""
    return _note(pid, "annotation", note, actor)


def retract(pid: str, reason: str, actor: str) -> str:
    return _note(pid, "retraction", reason, actor)


OWNER_QUOTE_MIN_LEN = 20
OWNER_MSG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")


def _known_visibility(value) -> str | None:
    return value if value in ("private", "public") else None


def visibility_sources(pid: str) -> tuple[str | None, str | None]:
    """Return (Seal-1 visibility, project-row visibility). Each is 'public', 'private', or None."""
    d = seal_doc(pid, "seal-1")
    seal_vis = _known_visibility((d or {}).get("visibility")) if d else None
    row = db.project(pid)
    db_vis = _known_visibility((row or {}).get("visibility")) if row else None
    return seal_vis, db_vis


def is_known_public(pid: str) -> bool:
    """A project is known public only if Seal-1 and the DB row both say exactly 'public'.

    The strictest of the two sources wins: a missing, unknown, or private value on either
    side is not public, so a reveal needs owner approval.
    """
    seal_vis, db_vis = visibility_sources(pid)
    return seal_vis == "public" and db_vis == "public"


def _refuse_reveal(pid: str, why: str) -> None:
    # The refusal must not mention salts or other sealed material.
    raise IntegrityError(f"{pid}: {why}")


def _validate_owner_approval(pid: str, owner_msg_id: str | None, owner_quote: str | None) -> tuple[str, str]:
    mid = (owner_msg_id or "").strip()
    quote = (owner_quote or "").strip()
    if not mid or not OWNER_MSG_ID_RE.fullmatch(mid):
        _refuse_reveal(
            pid,
            "visibility is not known to be public; a reveal needs a format-validated "
            "--owner-msg-id (3-64 characters: letters, digits, '.', '_' or '-') "
            f"and --owner-quote of at least {OWNER_QUOTE_MIN_LEN} characters",
        )
    if len(quote) < OWNER_QUOTE_MIN_LEN:
        _refuse_reveal(
            pid,
            "visibility is not known to be public; --owner-quote must be at least "
            f"{OWNER_QUOTE_MIN_LEN} characters (and --owner-msg-id must be valid)",
        )
    return mid, quote


def _record_reveal(pid: str, sha: str, n_files: int, *, actor: str,
                   owner_msg_id: str | None = None, owner_quote: str | None = None) -> None:
    """Internal-only record in studio.resolutions and studio.events. Never ledger-pushes the quote."""
    if owner_msg_id and owner_quote:
        note = f"revealed {n_files} files; owner-msg-id={owner_msg_id}; owner-quote={owner_quote}"
        db.q("INSERT INTO studio.resolutions(project_id, kind, note, actor, ledger_commit) VALUES (%s,'reveal',%s,%s,%s)",
             pid, note, actor, sha)
        db.event(pid, "audit", f"reveal approved by {actor} (msg {owner_msg_id})", actor=actor,
                 data={"owner_msg_id": owner_msg_id, "owner_quote": owner_quote, "ledger_sha": sha})
        return
    if not db.q1("SELECT 1 FROM studio.resolutions WHERE project_id=%s AND kind='reveal'", pid):
        db.q("INSERT INTO studio.resolutions(project_id, kind, note, actor, ledger_commit) VALUES (%s,'reveal',%s,%s,%s)",
             pid, f"revealed {n_files} files", actor, sha)


def reveal_project(pid: str, owner_msg_id: str | None = None, owner_quote: str | None = None,
                   actor: str = "cli") -> str:
    """Publish everything needed to recompute the verdict from public files. Idempotent.

    Revealing cannot be undone. Approval is required unless visibility is known to be
    exactly public (Seal-1 and the project row both 'public'). The flags are a
    format check only: --owner-msg-id must match OWNER_MSG_ID_RE and --owner-quote
    must be at least OWNER_QUOTE_MIN_LEN characters. Policy (enforced by the operator,
    not this function): the quote must be the owner's own words and the message id theirs.
    """
    approved_id = approved_quote = None
    if not is_known_public(pid):
        approved_id, approved_quote = _validate_owner_approval(pid, owner_msg_id, owner_quote)
    files: dict[str, bytes] = {}
    seals = db.q("""SELECT s.stage, s.salt_hex, s.doc, s.commitment FROM studio.seals s
                    JOIN studio.seal_pushes p USING (project_id, stage) WHERE s.project_id=%s""", pid)
    for s in seals:
        files[f"projects/{pid}/reveal/seals/{s["stage"]}.json"] = (json.dumps(
            {"stage": s["stage"], "commitment": s["commitment"], "salt_hex": s["salt_hex"], "doc": s["doc"]},
            indent=1, sort_keys=True) + "\n").encode()
    for name in ("decision.py", "decision.json", "plan.json", "attack-summary.json", "attack-a.json", "attack-b.json",
                 "REPORT.md", "checks-summary.json"):
        b = objstore.load_artefact(pid, name)
        if b is not None:
            files[f"projects/{pid}/reveal/{name}"] = b
    for seed, r in results_from_log(pid).items():
        b = objstore.load_artefact(pid, f"results/seed-{seed}-a{r['attempt']}.json")
        if b is None or hashlib.sha256(b).hexdigest() != r["sha256"]:
            raise IntegrityError(f"{pid}: result for seed {seed} missing or does not match the launch log")
        files[f"projects/{pid}/reveal/results/{seed}/result.json"] = b
    salt = db.q1("SELECT salt FROM studio.eval_salts WHERE project_id=%s", pid)
    if salt:
        files[f"projects/{pid}/reveal/eval-salt.json"] = (json.dumps({"salt": int(salt["salt"])}) + "\n").encode()
    rows = project_log(pid)
    files[f"projects/{pid}/reveal/launch-log.json"] = (json.dumps(
        {"project_id": pid, "rows": rows}, indent=1, default=str) + "\n").encode()
    sha = ledger_push.commit_files(files, f"reveal {pid}")
    _record_reveal(pid, sha, len(files), actor=actor,
                   owner_msg_id=approved_id, owner_quote=approved_quote)
    return sha


def family_members(family_id: str, exclude: str | None = None) -> list[dict]:
    rows = db.q("""SELECT p.id, p.title, p.created_at, s.doc->>'verdict' AS final_verdict
                   FROM studio.projects p LEFT JOIN studio.seals s ON s.project_id=p.id AND s.stage='final'
                   WHERE p.family_id=%s ORDER BY p.created_at""", family_id)
    return [{"id": r["id"], "title": r["title"], "created": r["created_at"].isoformat(timespec="minutes"),
             "final_verdict": r["final_verdict"]} for r in rows if r["id"] != exclude]
