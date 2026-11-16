"""Seal-1 and Seal-2 are publicly single-shot (reviews F2 + second review #1): every project's Seal-1 and
Seal-2 commitments are logged in Sigstore Rekor, a public append-only transparency log, under ONE
long-lived OPERATOR key whose public key is pinned here (OPERATOR_KEYS) and in the public repo.

Why one pinned key: a commitment + timestamps prove WHEN a seal existed, not that it was the ONLY one. A
per-project key chosen at Seal-1 can be chosen once per private "universe", so it proves nothing. With a
single pinned operator key, every seal the operator ever logs is in one public list:

  * The core signs {kind: seal-1, project_id, seal1_commitment} at Seal-1 and {kind: seal-2, project_id,
    seal2_commitment, beacon_round} at Seal-2 and logs each as a `hashedrekord` entry (Seal-2 before its
    drand round). The statement preimages go to the ledger (projects/<id>/seal-N.rekor.json).
  * A verifier lists every entry under the operator key and maps each to a published statement. A project
    verifies only if it has exactly one Seal-1 and one Seal-2 entry before its round, AND no entry under
    the key before its round is unpublished (an "orphan" could be a hidden alternative seal). An orphan
    is resolved only by publishing its preimage, which makes the alternative visible.

Offline checks: the Signed Entry Timestamp and the checkpoint signature are verified against Rekor's
pinned public key, and the Merkle inclusion proof against the checkpoint's root (RFC 6962/9162).
Needs `cryptography` (pinned in the core image; `pip install cryptography` for tools/verify.py).

Trust assumption: "every entry under the key" comes from Rekor's search index (/api/v1/index/retrieve),
which is not itself proven complete; see docs/SEALING.md. Rekor's public key was fetched once from
https://rekor.sigstore.dev/api/v1/log/publicKey on 2026-11-16; its log ID is sha256 of the DER key.

Operator key: ECDSA P-256, private half ONLY in a Kubernetes Secret mounted as a file
(ARCHLAB_OPERATOR_KEY_FILE), never in the DB, never logged. Rotation = a new OPERATOR_KEYS entry with a
valid_from date and a rotation signature by the previous key (tools/operator-key.py rotate)."""
from __future__ import annotations

import base64
import hashlib
import json
import urllib.request
from datetime import datetime

REKOR_URL = "https://rekor.sigstore.dev"
REKOR_PUBLIC_KEY_PEM = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----
"""
REKOR_LOG_ID = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"
STATEMENT_KINDS = {"seal-1": "archlab-seal-1-v1", "seal-2": "archlab-seal-2-v1"}
USER_AGENT = "archlab-seal/1"

# PINNED OPERATOR KEYS. Must be filled before archlab-wf-8 is deployed (the core refuses to start and every
# v2 project fails verification while this is empty). Create with `tools/operator-key.py new <file>`; paste
# the printed entry here; put the private file in the k8s Secret. Oldest first. Each later entry carries
# "rotation_signature": the previous key's signature over canonical {"new_key_sha256", "valid_from"}.
OPERATOR_KEYS: list[dict] = [
    # operator key 1, created 2026-11-16 (private key held by the operator, never in this repo)
    {"public_key_pem": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUirdyLJH+6yfgd/RPiZAevJy/VgD\nAJgfT0kxW84zAxpszzwGYnrGtWT30lefbEVKCsDs3tUMzYdJSnIFnnJuRw==\n-----END PUBLIC KEY-----\n",
     "valid_from": "2026-11-16T13:41:28+00:00"},
]


class RekorError(RuntimeError):
    pass


# ---------------------------------------------------------------- keys + statements
def new_keypair() -> tuple[str, str]:
    """(private PEM, public PEM) of a fresh ECDSA P-256 key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()
    pub = k.public_key().public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return priv, pub


def public_of(private_pem: str) -> str:
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key(private_pem.encode(), None)
    return k.public_key().public_bytes(serialization.Encoding.PEM,
                                       serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def key_sha256(public_pem: str) -> str:
    """sha256 of the DER SubjectPublicKeyInfo (stable across PEM line wrapping)."""
    from cryptography.hazmat.primitives import serialization
    der = serialization.load_pem_public_key(public_pem.encode()).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


GENESIS_PREV = "0" * 64


def statement(stage: str, project_id: str, commitment: str, beacon_round: int | None = None, *,
              seq: int, prev: str) -> bytes:
    """The bytes the operator key signs for a stage: canonical JSON (sorted keys, no spaces).
    Fourth review #6: every seal statement is a link of ONE chain - `seq` counts from 0 across all
    projects and `prev` is the sha256 of the statement with seq - 1 (GENESIS_PREV for seq 0)."""
    if type(seq) is not int or seq < 0 or not (isinstance(prev, str) and len(prev) == 64):
        raise ValueError("seq must be an int >= 0 and prev a sha256 hex digest")
    if stage == "seal-1":
        return _canon({"kind": STATEMENT_KINDS[stage], "project_id": project_id, "seal1_commitment": commitment,
                       "seq": seq, "prev": prev})
    if stage == "seal-2":
        return _canon({"kind": STATEMENT_KINDS[stage], "project_id": project_id, "seal2_commitment": commitment,
                       "beacon_round": int(beacon_round), "seq": seq, "prev": prev})
    raise ValueError(stage)


def statement_sha256(stmt: bytes) -> str:
    return hashlib.sha256(stmt).hexdigest()


ROTATION_KIND = "archlab-key-rotation-v1"
IN_PROGRESS_DAYS = 30  # third review #3: a project with a Seal-1 but no final record is "in progress" this long


def rotation_statement(new_key_sha256: str, valid_from: str) -> bytes:
    """Logged in Rekor under the PREVIOUS key, before valid_from (third review #2): a rotation cannot be
    back-dated, and a key rotates exactly once."""
    return _canon({"kind": ROTATION_KIND, "new_key_sha256": new_key_sha256, "valid_from": valid_from})


def _epoch(iso: str) -> int:
    d = datetime.fromisoformat(iso)
    if d.tzinfo is None:
        raise ValueError("needs a time zone")
    return int(d.timestamp())


def operator_key_problems(keys: list[dict] | None = None) -> list[str]:
    """The pinned chain: non-empty; valid_from dated and increasing; every later key carries the Rekor
    record of its rotation statement, signed by the previous key and integrated BEFORE its valid_from."""
    keys = OPERATOR_KEYS if keys is None else keys
    if not keys:
        return ["no operator Rekor key is pinned (sealkit/rekor.py OPERATOR_KEYS)"]
    out, prev = [], None
    for i, k in enumerate(keys):
        try:
            vf = _epoch(k["valid_from"])
            sha = key_sha256(k["public_key_pem"])
        except (KeyError, ValueError) as e:
            out.append(f"operator key {i}: malformed ({e})")
            continue
        if prev is not None:
            if not vf > prev[1]:
                out.append(f"operator key {i}: valid_from not after the previous key's")
            rec = k.get("rotation_record") or {}
            stmt = rotation_statement(sha, k["valid_from"])
            try:
                bad = verify_entry(rec["uuid"], rec["entry"]) + statement_problems(rec["entry"], stmt, prev[0])
                if rec.get("statement") != stmt.decode():
                    bad.append("record statement differs")
                if not bad and not int(rec["entry"]["integratedTime"]) < vf:
                    bad.append("logged after its valid_from (back-dated)")
            except (KeyError, TypeError, ValueError) as e:
                bad = [f"missing/malformed rotation_record ({e})"]
            if bad:
                out.append(f"operator key {i}: rotation not proven by a Rekor entry of the previous key: {'; '.join(bad)}")
        prev = (k["public_key_pem"], vf)
    return out


def operator_key(sha: str, keys: list[dict] | None = None) -> dict | None:
    for k in (OPERATOR_KEYS if keys is None else keys):
        if key_sha256(k["public_key_pem"]) == sha:
            return k
    return None


def current_key_at(t: datetime, keys: list[dict] | None = None) -> dict | None:
    """The pinned key in force at time t (latest valid_from <= t)."""
    best = None
    for k in (OPERATOR_KEYS if keys is None else keys):
        vf = datetime.fromisoformat(k["valid_from"])
        if vf <= t and (best is None or vf > datetime.fromisoformat(best["valid_from"])):
            best = k
    return best


def key_window(sha: str, keys: list[dict] | None = None) -> tuple[int, int | None] | None:
    """[valid_from, next key's valid_from) of a pinned key, in epoch seconds."""
    keys = OPERATOR_KEYS if keys is None else keys
    for i, k in enumerate(keys):
        if key_sha256(k["public_key_pem"]) == sha:
            return _epoch(k["valid_from"]), (_epoch(keys[i + 1]["valid_from"]) if i + 1 < len(keys) else None)
    return None


def load_operator_key(path: str) -> tuple[str, str]:
    """(private PEM, public PEM) from the mounted Secret file; refuses a key that is not pinned + current,
    and (POSIX) a file readable by group or others (third review #8: mount the Secret with defaultMode 0400)."""
    import os
    import stat
    if not path:
        raise RekorError("ARCHLAB_OPERATOR_KEY_FILE is not set")
    # k8s Secret files are owned by root with the pod's fsGroup, so the non-root core reads them through the
    # group bit (defaultMode 0440). Group write/exec and ANY world access are refused.
    if os.name == "posix" and os.stat(path).st_mode & (stat.S_IWGRP | stat.S_IXGRP | stat.S_IRWXO):
        raise RekorError("operator key file is world-accessible or group-writable: mount the Secret with defaultMode 0440")
    with open(path, encoding="ascii") as f:
        priv = f.read()
    pub = public_of(priv)
    probs = operator_key_problems()
    if probs:
        raise RekorError("; ".join(probs))
    if key_sha256(pub) != key_sha256(OPERATOR_KEYS[-1]["public_key_pem"]):
        raise RekorError("the mounted operator key is not the current pinned OPERATOR_KEYS entry")
    import time
    if time.time() < _epoch(OPERATOR_KEYS[-1]["valid_from"]):  # fourth review #2: its entries would be invalid
        raise RekorError("the mounted operator key is not valid yet (before its valid_from)")
    return priv, pub


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def proposed_entry(stmt: bytes, private_pem: str) -> dict:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = serialization.load_pem_private_key(private_pem.encode(), None)
    # RFC 6979 deterministic signature: a retried submission is byte-identical, so Rekor answers 409 with the
    # existing entry instead of logging a second one (which would fail "exactly one entry")
    sig = k.sign(stmt, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"apiVersion": "0.0.1", "kind": "hashedrekord",
            "spec": {"signature": {"content": _b64(sig), "publicKey": {"content": _b64(pub)}},
                     "data": {"hash": {"algorithm": "sha256", "value": hashlib.sha256(stmt).hexdigest()}}}}


# ---------------------------------------------------------------- HTTP (injectable for tests)
def _http(method: str, path: str, body: dict | None = None, timeout: int = 30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(REKOR_URL + path, data=data, method=method,
                                 headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                                          **({"Content-Type": "application/json"} if data else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def submit(entry: dict, http=_http) -> dict:
    """POST the entry; returns {uuid: entry}. An identical entry already in the log (HTTP 409) is fetched
    instead, so a crashed-and-retried submission converges on the same single entry."""
    import urllib.error
    try:
        return http("POST", "/api/v1/log/entries", entry)
    except urllib.error.HTTPError as e:
        if e.code != 409:
            raise
        loc = e.headers.get("Location") or ""
        uuid = loc.rstrip("/").rsplit("/", 1)[-1]
        if not uuid:
            raise
        return get_entry(uuid, http)


def get_entry(uuid: str, http=_http) -> dict:
    return http("GET", f"/api/v1/log/entries/{uuid}")


def get_entries(uuids: list[str], http=_http) -> dict:
    """{uuid: entry} for many UUIDs via POST /api/v1/log/entries/retrieve, 10 per request (the
    SearchLogQuery maxItems in Rekor's openapi.yaml)."""
    out = {}
    uuids = list(uuids)
    for i in range(0, len(uuids), 10):
        for item in http("POST", "/api/v1/log/entries/retrieve", {"entryUUIDs": uuids[i:i + 10]}) or []:
            out.update(item)
    return out


def search_by_public_key(public_pem: str, http=_http) -> list[str]:
    """Every entry UUID Rekor has indexed under this public key. Rekor's openapi.yaml marks
    /api/v1/index/retrieve EXPERIMENTAL and deprecated, "may be incomplete", and it has no paging (the
    server returns all matches in one array; checked against sigstore/rekor main, 2026-11-17). That is a
    stated trust assumption (docs/SEALING.md)."""
    return list(http("POST", "/api/v1/index/retrieve",
                     {"publicKey": {"format": "x509", "content": _b64(public_pem.encode())}}) or [])


# ---------------------------------------------------------------- offline verification
def _verify_ecdsa(pub_pem: str, sig: bytes, msg: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        serialization.load_pem_public_key(pub_pem.encode()).verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def log_id(pub_pem: str | None = None) -> str:
    from cryptography.hazmat.primitives import serialization
    pub_pem = pub_pem or REKOR_PUBLIC_KEY_PEM
    der = serialization.load_pem_public_key(pub_pem.encode()).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def root_from_inclusion(index: int, size: int, leaf: bytes, proof: list[bytes]) -> bytes:
    """RFC 9162 section 2.1.3.2."""
    if not 0 <= index < size:
        raise RekorError("inclusion proof: index outside the tree")
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            raise RekorError("inclusion proof too long")
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while True:
                    fn, sn = fn >> 1, sn >> 1
                    if fn & 1 or fn == 0:
                        break
        else:
            r = _node(r, p)
        fn, sn = fn >> 1, sn >> 1
    if sn != 0:
        raise RekorError("inclusion proof too short")
    return r


def _checkpoint(text: str, pub_pem: str) -> tuple[int, bytes, list[str]]:
    """(tree size, root hash, problems) of a signed checkpoint note."""
    body, sep, sigs = text.partition("\n\n")
    if not sep:
        return 0, b"", ["checkpoint: not a signed note"]
    lines = body.split("\n")
    try:
        size, root = int(lines[1]), base64.b64decode(lines[2])
    except (IndexError, ValueError):
        return 0, b"", ["checkpoint: malformed"]
    ok = False
    for line in sigs.strip("\n").split("\n"):
        parts = line.split(" ")
        if len(parts) == 3 and parts[0] == "—":
            raw = base64.b64decode(parts[2])
            ok = ok or _verify_ecdsa(pub_pem, raw[4:], (body + "\n").encode())
    return size, root, ([] if ok else ["checkpoint signature does not verify against the pinned Rekor key"])


def verify_entry(uuid: str, e: dict, pub_pem: str | None = None) -> list[str]:
    """Problems with one Rekor entry, checked offline: log identity, SET, inclusion proof, checkpoint."""
    pub_pem = pub_pem or REKOR_PUBLIC_KEY_PEM
    probs = []
    if e.get("logID") != log_id(pub_pem):
        probs.append(f"entry logID {e.get('logID')} is not the pinned Rekor log")
    body = base64.b64decode(e.get("body", ""))
    leaf = hashlib.sha256(b"\x00" + body).digest()
    if not uuid.endswith(leaf.hex()):
        probs.append("entry UUID does not name this body")
    ver = e.get("verification") or {}
    set_payload = json.dumps({"body": e.get("body"), "integratedTime": e.get("integratedTime"),
                              "logID": e.get("logID"), "logIndex": e.get("logIndex")},
                             sort_keys=True, separators=(",", ":")).encode()
    try:
        set_ok = _verify_ecdsa(pub_pem, base64.b64decode(ver.get("signedEntryTimestamp", "")), set_payload)
    except ValueError:
        set_ok = False
    if not set_ok:
        probs.append("signed entry timestamp does not verify against the pinned Rekor key")
    ip = ver.get("inclusionProof") or {}
    try:
        root = root_from_inclusion(int(ip["logIndex"]), int(ip["treeSize"]), leaf,
                                   [bytes.fromhex(h) for h in ip["hashes"]])
        if root.hex() != ip["rootHash"]:
            probs.append("inclusion proof does not reach the stated root")
        size, croot, cp = _checkpoint(ip["checkpoint"], pub_pem)
        probs += cp
        if (size, croot) != (int(ip["treeSize"]), root):
            probs.append("checkpoint does not commit to the inclusion proof's tree")
    except (KeyError, ValueError, RekorError) as x:
        probs.append(f"inclusion proof: {x}")
    return probs


def statement_problems(e: dict, stmt: bytes, public_pem: str) -> list[str]:
    """Does this entry log exactly `stmt`, signed by `public_pem`?"""
    try:
        body = json.loads(base64.b64decode(e["body"]))
        spec = body["spec"]
        if body.get("kind") != "hashedrekord":
            return ["entry is not a hashedrekord"]
        if key_sha256(base64.b64decode(spec["signature"]["publicKey"]["content"]).decode()) != key_sha256(public_pem):
            return ["entry is signed by another key"]
        if spec["data"]["hash"] != {"algorithm": "sha256", "value": hashlib.sha256(stmt).hexdigest()}:
            return ["entry logs a different statement (another commitment, project or round)"]
        if not _verify_ecdsa(public_pem, base64.b64decode(spec["signature"]["content"]), stmt):
            return ["entry signature does not verify"]
    except (KeyError, ValueError, TypeError) as x:
        return [f"entry body unreadable: {x}"]
    return []


def _signer_sha(e: dict) -> str | None:
    try:
        body = json.loads(base64.b64decode(e["body"]))
        return key_sha256(base64.b64decode(body["spec"]["signature"]["publicKey"]["content"]).decode())
    except Exception:  # noqa: BLE001
        return None


def artifact_hash(e: dict) -> str | None:
    """The sha256 of the logged statement (hashedrekord data.hash). Third review #4: entries are counted by
    THIS, never by entry UUID, so a re-encoded (malleated) copy of a published entry adds nothing."""
    try:
        h = json.loads(base64.b64decode(e["body"]))["spec"]["data"]["hash"]
        return h["value"] if h.get("algorithm") == "sha256" else None
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- the public ledger index
INDEX_DIR = "rekor-index"  # fourth review #7: one immutable file per logged statement
KIND_STAGE = {v: k for k, v in STATEMENT_KINDS.items()}


def index_path(stmt_sha256: str) -> str:
    return f"{INDEX_DIR}/{stmt_sha256[:2]}/{stmt_sha256}.json"


def index_file(path: str, record: dict) -> bytes:
    """The ledger index file of one logged statement: its record (statement preimage + Rekor entry) and the
    ledger path of the project record. Committed in the same commit as that record; never changed."""
    return _canon({"path": path, "uuid": record["uuid"], "statement": record["statement"], "entry": record["entry"]})


def audit(pid: str, *, seal1_key_sha: str, seal1_commitment: str, seal2_commitment: str | None,
          beacon_round: int | None, round_time: int, seal1_deadline: int | None, index_files: dict,
          search, get_entries, keys: list[dict] | None = None) -> tuple[list[tuple], dict]:
    """Single-shot + completeness for one project across EVERY pinned operator key (reviews 2-4).
    Returns ((status, message) checks, info) with status True/False or None for a NOTE, and info =
    {"seal2_time", "has_seal2_statement", "siblings": {project: {seal1_commitment, seal1_time, has_seal2}}}.

    index_files   {ledger path under rekor-index/: bytes} - every published statement + its Rekor entry
    search        public key PEM -> entry UUIDs Rekor indexes under it (fork detection)
    get_entries   [uuid] -> {uuid: entry}; only for UUIDs not in the index

    Rules: an index file must sit at rekor-index/<aa>/<sha256(statement)>.json, verify offline, be signed by
    a pinned key and bind its statement's project to its record path. Statements are counted by hash. An
    entry outside its key's validity window is invalid (it counts for no project) and only NOTEd. The seal
    statements form one chain (seq, prev): it must be gap- and fork-free up to this project's last link.
    This project needs exactly one Seal-1 (signed by the key Seal-1 names, before Seal-2 was created) and,
    with a round, exactly one Seal-2 before it. Any unpublished statement under a pinned key before this
    round FAILS (hidden alternative). Projects logged before the round must at least have a published
    Seal-1 statement; the caller verifies their ledger records (verify.py sibling checks)."""
    keys = OPERATOR_KEYS if keys is None else keys
    kp = operator_key_problems(keys)
    if kp:
        return [(False, "; ".join(kp))], {}
    out = []
    pinned = {key_sha256(k["public_key_pem"]): k for k in keys}

    def in_window(signer, t):
        w = key_window(signer, keys) if signer in pinned else None
        return w is not None and w[0] <= t and (w[1] is None or t < w[1])

    known, leaves, out_of_window = {}, set(), []  # artifact hash -> {stage, stmt, time, signer, uuid}
    links = {}  # final review #2: EVERY verified seal statement by a pinned key, in window or not -> the chain

    def add(h, stage, stmt, e, uuid):
        t, signer = int(e["integratedTime"]), _signer_sha(e)
        leaves.add(uuid[-64:])
        if stage in ("seal-1", "seal-2"):
            links[h] = {"stmt": stmt}
        if not in_window(signer, t):
            out_of_window.append(f"{stage} {stmt.get('project_id', '')}".strip())
            return  # fourth review #2: invalid for any project, never a global FAIL
        if h not in known or t < known[h]["time"]:
            known[h] = {"stage": stage, "stmt": stmt, "time": t, "signer": signer, "uuid": uuid}

    for k in keys[1:]:
        rec = k["rotation_record"]
        add(artifact_hash(rec["entry"]), "rotation", json.loads(rec["statement"]), rec["entry"], rec["uuid"])
    bad_files = []
    for fpath, raw in sorted(index_files.items()):
        try:
            r = json.loads(raw)
            stmt_b = r["statement"].encode()
            h = hashlib.sha256(stmt_b).hexdigest()
            if fpath != index_path(h):
                raise ValueError("not stored under its statement hash")
            st = json.loads(stmt_b)
            stage = KIND_STAGE[st["kind"]]
            if r["path"] != f"projects/{st['project_id']}/{stage}.rekor.json":
                raise ValueError(f"path {r['path']} does not belong to project {st['project_id']} {stage}")
            if type(st.get("seq")) is not int or not isinstance(st.get("prev"), str):
                raise ValueError("statement has no chain link (seq, prev)")
            signer = _signer_sha(r["entry"])
            if signer not in pinned:
                raise ValueError("not signed by a pinned operator key")
            p = verify_entry(r["uuid"], r["entry"]) + statement_problems(r["entry"], stmt_b, pinned[signer]["public_key_pem"])
            if p:
                raise ValueError("; ".join(p))
            add(h, stage, st, r["entry"], r["uuid"])
        except (KeyError, TypeError, ValueError, AttributeError) as x:
            bad_files.append(f"{fpath}: {str(x)[:120]}")
    out.append((not bad_files, f"every ledger index file ({len(index_files)}) verifies and binds its project to its "
                               "own path" + (f" ({'; '.join(bad_files[:3])})" if bad_files else "")))

    found = {}  # signer sha -> {leaf: uuid}
    for sha, k in pinned.items():
        try:
            found[sha] = {u[-64:]: u for u in search(k["public_key_pem"])}
        except Exception as x:  # noqa: BLE001 - completeness cannot be shown: fail closed
            out.append((False, f"Rekor search under operator key {sha[:12]} failed: {x}"))
    unknown = sorted({u for d in found.values() for leaf, u in d.items() if leaf not in leaves})
    fetched = {}
    if unknown:
        try:
            fetched = {u[-64:]: (u, e) for u, e in get_entries(unknown).items()}
        except Exception as x:  # noqa: BLE001
            out.append((False, f"{len(unknown)} operator-key entries not in the ledger index could not be fetched: {x}"))
        missing = [u for u in unknown if u[-64:] not in fetched]
        if fetched and missing:
            out.append((False, f"{len(missing)} operator-key entries could not be fetched from Rekor"))
    orphans_pre, orphans_post, unverifiable = [], 0, 0
    for leaf, (u, e) in sorted(fetched.items()):
        signer = _signer_sha(e)
        if u[-64:] != leaf or verify_entry(u, e) or signer not in pinned:
            unverifiable += 1  # not a real entry of the pinned log by a pinned key: cannot hide a seal
            continue
        h = artifact_hash(e)
        if h in known:
            continue  # another entry of a published statement (retry or re-encoding): never an orphan
        t = int(e["integratedTime"])
        if not in_window(signer, t):
            out_of_window.append(f"unpublished {leaf[:12]}")
            continue  # cannot be any project's valid seal
        if t < round_time:
            orphans_pre.append(leaf[:16])
        else:
            orphans_post += 1
    if out_of_window:
        out.append((None, f"{len(out_of_window)} entr{'y' if len(out_of_window) == 1 else 'ies'} outside their key's "
                          f"validity window are invalid and ignored: {', '.join(out_of_window[:5])}"))
    if unverifiable:
        out.append((None, f"{unverifiable} search hit(s) under the operator keys are not verifiable entries of the "
                          "pinned log by a pinned key (ignored: they cannot hide a seal)"))

    info = {"seal2_time": None, "has_seal2_statement": False, "siblings": {}}
    own_seqs = []
    for stage, field, commitment in (("seal-1", "seal1_commitment", seal1_commitment),
                                     ("seal-2", "seal2_commitment", seal2_commitment)):
        mine = [v for v in known.values() if v["stage"] == stage and v["stmt"].get("project_id") == pid]
        if stage == "seal-2":
            info["has_seal2_statement"] = bool(mine)
            if beacon_round is None:
                out.append((not mine, "no Seal-2 statement exists for this project (it has no Seal-2)"))
                continue
        pre = [v for v in mine if v["time"] < round_time]
        own_seqs += [v["stmt"]["seq"] for v in pre]  # links that count for this project
        ok = len(pre) == 1 and pre[0]["stmt"].get(field) == commitment and pre[0]["signer"] == seal1_key_sha
        if ok and stage == "seal-1" and seal1_deadline is not None:
            ok = pre[0]["time"] < seal1_deadline
        if ok and stage == "seal-2":
            ok = pre[0]["stmt"].get("beacon_round") == beacon_round
            info["seal2_time"] = pre[0]["time"]
        out.append((ok, f"exactly one {stage} statement for this project before the round ({len(pre)} found), "
                        f"logging this {stage} commitment, signed by the operator key Seal-1 names"
                    + (" and logged before Seal-2 was created" if stage == "seal-1" else "")))
        hidden = [v for v in pre if v["uuid"][-64:] not in found.get(v["signer"], {})]
        if hidden:
            out.append((False, f"Rekor's search index does not return this project's {stage} entry "
                               "(fork detection cannot be checked)"))

    # fourth review #6: the statement chain is gap- and fork-free up to this project's last link
    if own_seqs:
        m = max(own_seqs)
        by_seq = {}  # the chain is walked over all verified links; key windows only govern per-project counting
        for h, v in links.items():
            by_seq.setdefault(v["stmt"]["seq"], []).append((h, v))
        probs = []
        prev = GENESIS_PREV
        for s in range(m + 1):
            links = by_seq.get(s, [])
            if len(links) != 1:
                probs.append(f"seq {s}: {len(links)} published statements")
                break
            h, v = links[0]
            if v["stmt"]["prev"] != prev:
                probs.append(f"seq {s}: prev does not link to seq {s - 1}")
                break
            prev = h
        out.append((not probs, f"the operator statement chain is published without gaps or forks up to this "
                               f"project's last link (seq 0..{m})" + (f" ({probs[0]})" if probs else "")))

    out.append((not orphans_pre, f"no unpublished statement under any pinned operator key before this "
                                 f"project's round ({len(orphans_pre)} found"
                + (f": {', '.join(orphans_pre[:5])}" if orphans_pre else "") + ")"))
    if orphans_post:
        out.append((None, f"{orphans_post} unpublished operator-key entr{'y' if orphans_post == 1 else 'ies'} after "
                          "this project's round (cannot affect it)"))

    no_seal1 = []
    for v in known.values():
        p = v["stmt"].get("project_id")
        if v["stage"] not in ("seal-1", "seal-2") or p == pid or v["time"] >= round_time:
            continue
        sib = info["siblings"].setdefault(p, {"seal1_commitment": None, "seal1_time": None, "has_seal2": False})
        if v["stage"] == "seal-2":
            sib["has_seal2"] = True
    for p, sib in info["siblings"].items():
        s1s = [v for v in known.values() if v["stage"] == "seal-1" and v["stmt"].get("project_id") == p]
        if len(s1s) != 1:
            no_seal1.append(f"{p} ({len(s1s)} published Seal-1)")
        else:
            sib["seal1_commitment"], sib["seal1_time"] = s1s[0]["stmt"]["seal1_commitment"], s1s[0]["time"]
    out.append((not no_seal1, f"every other project logged before this round has exactly one published Seal-1 "
                              f"({len(info['siblings'])} checked)" + (f"; not: {', '.join(no_seal1[:5])}" if no_seal1 else "")))
    return out, info
