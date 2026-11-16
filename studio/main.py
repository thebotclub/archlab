"""Entry point: `python -m studio.main COMMAND`

  serve                          web app + DBOS workflows (app DB role; refuses to start with pending migrations)
  migrate                        apply db/*.sql as the schema owner (migration Job only)
  owner EMAIL                    set the owner password (stdin) - revokes that user's sessions
  totp-enroll EMAIL              print an otpauth:// URI for a new TOTP secret
  api-token EMAIL SCOPE DAYS     print a new scoped API token (read | operate)
  revoke-sessions EMAIL          sign a user out everywhere
  annotate PID NOTE...           ledgered operator note on a project (never write studio.events by hand)
  reveal PID [--owner-msg-id ID] [--owner-quote TEXT]
                                push a project's salts/docs/results to the ledger (normally done at publication).
                                A reveal is refused unless visibility is known to be public, or both
                                --owner-msg-id (format-validated) and --owner-quote (minimum length) are given
  publish                        rebuild + deploy the public site from approved posts
  drill                          monthly restore drill (CronJob; needs the drill service account)
"""
import argparse
import ast
import hashlib
import os
import sys
from pathlib import Path

# DBOS only recovers workflows started under the same application version. The version is pinned to a
# fingerprint of the workflow's step sequence (review M4): changing project_workflow's body or the set of
# steps changes the fingerprint, the core refuses to start, and the change must be acknowledged here by
# bumping WORKFLOW_VERSION + WORKFLOW_FINGERPRINT (and draining/migrating in-flight projects - RUNBOOK).
WORKFLOW_VERSION = "archlab-wf-8"
WORKFLOW_FINGERPRINT = "be702e5140a72e47"

# Plain helpers whose logic decides the workflow's control flow (which steps run, in which order). A change
# to any of them changes what a replay would do, so they are part of the fingerprint too (archlab-wf-7).
CONTROL_FLOW_HELPERS = ("blocking_findings", "merge_ledger", "design_feedback", "loop_decision",
                        "clamp_recommendation", "auto_approve_check", "_recommend", "_model_step", "_report")


def workflow_fingerprint(src: str | None = None) -> str:
    if src is None:
        src = (Path(__file__).resolve().parent / "workflow.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    parts, helpers = [], {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            decos = [ast.unparse(d) for d in node.decorator_list]
            if any("DBOS.step" in d for d in decos):
                parts.append(f"step:{node.name}")
            if any("DBOS.workflow" in d for d in decos):
                parts.append(f"workflow:{node.name}:{ast.dump(node, include_attributes=False)}")
            if node.name in CONTROL_FLOW_HELPERS:
                helpers[node.name] = ast.dump(node, include_attributes=False)
    missing = sorted(set(CONTROL_FLOW_HELPERS) - set(helpers))
    if missing:  # a renamed helper must be renamed here too, never silently dropped from the fingerprint
        raise RuntimeError(f"control-flow helpers missing from workflow.py: {missing}")
    parts += [f"helper:{n}:{helpers[n]}" for n in CONTROL_FLOW_HELPERS]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]


def launch_dbos() -> None:
    from dbos import DBOS

    from . import db

    got = workflow_fingerprint()
    if got != WORKFLOW_FINGERPRINT:
        raise SystemExit(f"workflow step sequence changed (fingerprint {got} != {WORKFLOW_FINGERPRINT}): bump "
                         "WORKFLOW_VERSION and WORKFLOW_FINGERPRINT in studio/main.py and follow the RUNBOOK "
                         "for in-flight projects")
    from sealkit import beacon
    if not beacon.bls_available():  # review F4: the core never accepts a drand round it cannot BLS-verify
        raise SystemExit("py_ecc is not installed: the core cannot verify drand beacons (requirements-core.txt)")
    from sealkit import rekor
    from .config import S
    try:  # second review #1: every v2 seal is logged under the pinned operator key; refuse to run without it
        rekor.load_operator_key(S.operator_key_file)
    except (rekor.RekorError, OSError, ValueError) as e:
        raise SystemExit(f"operator Rekor key unusable: {type(e).__name__}: {str(e)[:200]}") from None
    DBOS(config={"name": "archlab-studio", "system_database_url": db.dsn(),
                 "application_version": WORKFLOW_VERSION,
                 "executor_id": "archlab-core"})
    from . import maintenance, workflow  # noqa: F401  registers workflows before launch
    DBOS.launch()
    DBOS.register_queue(workflow.PROJECTS_QUEUE, global_concurrency=workflow.PROJECTS_CONCURRENCY,
                        on_conflict="always_update")
    maintenance.apply()

def parse_reveal_args(argv: list[str]) -> tuple[str, str | None, str | None]:
    """argv is the tokens after 'reveal'. Returns (pid, owner_msg_id, owner_quote).

    Each flag takes exactly one value, so `--owner-quote --force` is a usage error
    rather than treating `--force` as the quote.
    """
    usage = "usage: python -m studio.main reveal PID [--owner-msg-id ID] [--owner-quote TEXT]"
    parser = argparse.ArgumentParser(prog="python -m studio.main reveal", add_help=False)
    parser.add_argument("pid")
    parser.add_argument("--owner-msg-id", default=None)
    parser.add_argument("--owner-quote", default=None)
    try:
        ns = parser.parse_args(argv)
    except SystemExit as exc:
        raise SystemExit(usage) from exc
    return ns.pid, ns.owner_msg_id, ns.owner_quote


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    from . import db
    if cmd == "migrate":
        print("applied:", db.migrate())
    elif cmd == "serve":
        pending = db.pending_migrations()
        if pending:
            raise SystemExit(f"pending migrations {pending}: run the archlab-migrate Job first (tools/deploy.sh)")
        db.q("INSERT INTO studio.boots(image) VALUES (%s)", os.environ.get("ARCHLAB_CORE_IMAGE", ""))
        launch_dbos()
        import uvicorn

        from .web import app
        from .config import S
        uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), proxy_headers=True,
                    forwarded_allow_ips=S.forwarded_allow_ips or None, access_log=False)
    elif cmd == "owner":
        from . import auth
        pw = sys.stdin.readline().strip()
        if len(pw) < 16:
            raise SystemExit("password via stdin, >= 16 chars")
        auth.ensure_owner(sys.argv[2], pw)
        print("owner set")
    elif cmd == "totp-enroll":
        from . import auth
        print(auth.enroll_totp(sys.argv[2]))
    elif cmd == "api-token":
        from . import auth
        print(auth.create_api_token(sys.argv[2], sys.argv[3], int(sys.argv[4])))
    elif cmd == "revoke-sessions":
        from . import auth
        print("sessions revoked:", auth.revoke_sessions_for(sys.argv[2]))
    elif cmd == "annotate":
        from . import integrity
        note = " ".join(sys.argv[3:]).strip()
        if len(note) < 10:
            raise SystemExit("note too short")
        print(integrity.annotate(sys.argv[2], note, f"operator:{os.environ.get('ARCHLAB_OPERATOR', 'cli')}"))
    elif cmd == "backfill-final":
        # review 2 (H6): projects finished before the final-record stage existed get one now, marked as a
        # backfill (their verdict was computed by the older pipeline).
        from . import db, integrity
        for p in db.q("""SELECT id, verdict, family_id FROM studio.projects WHERE status IN ('done','stopped','failed')
                         AND id NOT IN (SELECT project_id FROM studio.seals WHERE stage='final')"""):
            seals = {st: integrity.seal_doc(p["id"], st) for st in ("seal-1", "seal-2", "decision")}
            rows = integrity.project_log(p["id"])
            doc = {"kind": "final", "project_id": p["id"], "verdict": p["verdict"] or "ERROR", "mechanical_verdict": None,
                   "qualifier": None, "stop_reason": None, "backfilled": True,
                   "commitments": {st: (d["_commitment"] if d else None) for st, d in seals.items()},
                   "attack_summary_sha256": None, "family_id": p["family_id"],
                   "family_members": integrity.family_members(p["family_id"], exclude=p["id"]),
                   "launch_log": {"rows": len(rows), "row_hashes": [r["row_hash"] for r in rows]}}
            integrity.seal(p["id"], "final", doc)
            print("final backfilled:", p["id"], p["verdict"])
    elif cmd == "reveal":
        from . import integrity
        pid, msg_id, quote = parse_reveal_args(sys.argv[2:])
        print(integrity.reveal_project(pid, owner_msg_id=msg_id, owner_quote=quote,
                                       actor=f"operator:{os.environ.get('ARCHLAB_OPERATOR', 'cli')}"))
    elif cmd == "publish":
        from . import site
        print(site.publish_all())
    elif cmd == "drill":
        from . import drill
        drill.run()
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
