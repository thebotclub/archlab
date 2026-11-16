#!/usr/bin/env python3
"""Find Rekor entries under the pinned operator keys that the ledger index does not publish ("orphans"),
and publish their statements (third review #5). Operator tool; DRY RUN unless --apply.

    python tools/reconcile_rekor.py            # list orphans and what would be published
    python tools/reconcile_rekor.py --apply    # publish matched records + index files to the ledger

Runs where the core runs (needs the studio DB, whose studio.operator_chain holds every statement the core
ever allocated, and the ledger credential for --apply). An orphan before some project's drand round makes
that project fail verification, so the only safe response is to publish the statement - which is what
this does. A statement is matched by its sha256 against the operator chain; an orphan the chain does not
explain is printed loudly and left alone (it was not made by this core: treat as an operator-key
compromise). Only entries that verify offline and are signed by a pinned key are considered."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sealkit import rekor  # noqa: E402


def find_orphans(index_files: dict, search, get_entries, keys: list[dict] | None = None) -> dict:
    """{uuid: entry} of verifiable entries under any pinned key whose statement hash the index lacks."""
    keys = rekor.OPERATOR_KEYS if keys is None else keys
    pinned = {rekor.key_sha256(k["public_key_pem"]) for k in keys}
    published, leaves = set(), set()
    for k in keys[1:]:
        published.add(rekor.artifact_hash(k["rotation_record"]["entry"]))
        leaves.add(k["rotation_record"]["uuid"][-64:])
    for raw in index_files.values():
        r = json.loads(raw)
        published.add(hashlib.sha256(r["statement"].encode()).hexdigest())
        leaves.add(r["uuid"][-64:])
    unknown = sorted({u for k in keys for u in search(k["public_key_pem"]) if u[-64:] not in leaves})
    out = {}
    for u, e in (get_entries(unknown) if unknown else {}).items():
        if not rekor.verify_entry(u, e) and rekor._signer_sha(e) in pinned and rekor.artifact_hash(e) not in published:
            out[u] = e
    return out


def candidates_from_chain(rows: list[dict]) -> dict:
    """sha256(statement) -> (record ledger path, statement) for every studio.operator_chain row."""
    return {r["stmt_sha256"]: (f"projects/{r['project_id']}/{r['stage']}.rekor.json", r["statement"].encode())
            for r in rows}


def plan(orphans: dict, candidates: dict) -> tuple[list[tuple[str, dict]], list[str]]:
    """([(ledger path, record)], [unmatched uuid])"""
    actions, unmatched = [], []
    for u, e in sorted(orphans.items()):
        c = candidates.get(rekor.artifact_hash(e))
        if c is None:
            unmatched.append(u)
        else:
            actions.append((c[0], {"uuid": u, "entry": e, "statement": c[1].decode()}))
    return actions, unmatched


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="publish (default: dry run)")
    a = ap.parse_args()
    from studio import db, ledger_push
    from studio.config import S
    import verify
    index = verify.ledger_index_files(S.ledger_repo, S.ledger_branch)
    orphans = find_orphans(index, rekor.search_by_public_key, rekor.get_entries)
    rows = db.q("SELECT seq, stmt_sha256, statement, project_id, stage FROM studio.operator_chain")
    actions, unmatched = plan(orphans, candidates_from_chain(rows))
    print(f"{len(orphans)} orphan(s) under the pinned operator keys; {len(actions)} matched to the operator chain")
    for path, rec in actions:
        print(f"  {'PUBLISH' if a.apply else 'would publish'} {path} (entry {rec['uuid'][-16:]})")
        if a.apply:
            files = {rekor.index_path(hashlib.sha256(rec["statement"].encode()).hexdigest()): rekor.index_file(path, rec)}
            if ledger_push.read_file(path) is None:  # the record path is immutable: if taken, index file only
                files[path] = (json.dumps(rec, indent=1, sort_keys=True) + "\n").encode()
            ledger_push.commit_files(files, f"reconcile {path}")
    for u in unmatched:
        print(f"  UNEXPLAINED entry {u}: no operator-chain statement matches - treat as operator-key compromise")
    return 1 if unmatched else 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main())
