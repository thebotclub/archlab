#!/usr/bin/env python3
"""Create or rotate the long-lived ArchLab operator Rekor key (sealkit/rekor.py OPERATOR_KEYS).

    python tools/operator-key.py new  PRIVATE_KEY_FILE [--valid-from ISO]
    python tools/operator-key.py rotate OLD_PRIVATE_KEY_FILE NEW_PRIVATE_KEY_FILE --valid-from ISO [--submit]

`new` writes a fresh ECDSA P-256 private key to PRIVATE_KEY_FILE (mode 0600, refuses to overwrite) and
prints the OPERATOR_KEYS entry to paste into sealkit/rekor.py (public key + valid_from + sha256).
`rotate` does the same for the new key and builds the rotation statement {kind, new_key_sha256,
valid_from} signed by the OLD key. With --submit it logs it in Rekor (live write) and prints the entry with
its "rotation_record"; tools/verify.py accepts the new key only if that entry verifies and was integrated
BEFORE valid_from (no back-dating), and every entry under the old key must predate valid_from. DRAIN all
in-flight projects before valid_from: a project whose Seal-1 named the old key cannot log its Seal-2.

The private key never goes to stdout or a log. Put it in the core's k8s Secret (mounted as a file at the
path in ARCHLAB_OPERATOR_KEY_FILE), keep an offline backup, then delete the local file."""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sealkit import rekor  # noqa: E402


def _write_private(path: str) -> str:
    priv, pub = rekor.new_keypair()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite an existing key
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(priv)
    return pub


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new")
    n.add_argument("private_key_file")
    n.add_argument("--valid-from", default=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    r = sub.add_parser("rotate")
    r.add_argument("old_private_key_file")
    r.add_argument("new_private_key_file")
    r.add_argument("--valid-from", required=True)
    r.add_argument("--submit", action="store_true", help="log the rotation statement in Rekor (live write)")
    a = ap.parse_args()
    vf = datetime.fromisoformat(a.valid_from)
    if vf.tzinfo is None:
        raise SystemExit("--valid-from needs a time zone, e.g. 2026-11-20T00:00:00+00:00")
    out_file = a.private_key_file if a.cmd == "new" else a.new_private_key_file
    pub = _write_private(out_file)
    entry = {"public_key_pem": pub, "valid_from": a.valid_from}
    if a.cmd == "rotate":
        stmt = rekor.rotation_statement(rekor.key_sha256(pub), a.valid_from)
        proposed = rekor.proposed_entry(stmt, Path(a.old_private_key_file).read_text(encoding="ascii"))
        if not a.submit:
            print("# DRY RUN: the rotation statement below is NOT logged; re-run with --submit to log it in Rekor")
            print("# statement: " + stmt.decode())
        else:
            (uuid, e), = rekor.submit(proposed).items()
            entry["rotation_record"] = {"uuid": uuid, "entry": e, "statement": stmt.decode()}
    print(f"# private key written to {out_file} (0600). Put it in the k8s Secret; do not commit it.")
    print(f"# key sha256 {rekor.key_sha256(pub)}; append this entry to OPERATOR_KEYS in sealkit/rekor.py:")
    print(json.dumps(entry, indent=4))
    return 0


if __name__ == "__main__":
    sys.exit(main())
