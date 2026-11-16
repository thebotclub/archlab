#!/usr/bin/env python3
"""Independently verify a PUBLISHED ArchLab project from the public ledger alone (review C1.4).

    python tools/verify.py p20261111-abcdef [--ledger thebotclub/archlab-ledger] [--branch master]

Checks, using nothing but public files:
 1. every revealed stage (seal-1, seal-2, decision, final): sha256(salt || canonical(doc)) == the
    commitment in <stage>.commit.json, and both RFC 3161 replies verify (signature + CA chain) over it
 2. the chain: seal-2 -> seal-1, decision -> seal-1 + seal-2, final -> all three
 3. decision.py is the script Seal-1 committed to
 4. every result file hashes to the value in the decision record AND in the launch log
 5. every launch-log row's hash recomputes from its fields; the set equals the final record's row hashes
 6. the hidden eval salt. Schema v1 (operator-drawn salt): only for a Seal-1 stamped before
    V1_CUTOVER_UTC; it matches Seal-1's hash. Schema v2: the seals satisfy their schema (determinism class,
    beacon_round); Seal-1 and Seal-2 were each logged EXACTLY ONCE in Sigstore Rekor under the pinned operator
    key, with no unpublished operator-key entry before the round
    (entry SET, inclusion proof and checkpoint verified offline against the pinned Rekor key); the drand
    round Seal-2 names lies more than 60 s after every Seal-2 RFC 3161 genTime and the Rekor entry; chain,
    randomness and BLS signature re-check (py_ecc; without it only a NOTE); the salt recomputes.
    Only the known proof files may exist per stage, and every TSA reply present must be listed.
 7. re-running the sealed decision script on the revealed results gives the committed verdict
Exit code 0 = everything verified."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sealkit import beacon  # noqa: E402
from sealkit.canonical import canonical  # noqa: E402
from sealkit.schema import SealError, validate_seal1, validate_seal2  # noqa: E402
from sealkit.timestamps import rfc3161_inspect, rfc3161_verify  # noqa: E402


def fetch(repo: str, branch: str, path: str) -> bytes | None:
    try:
        with urllib.request.urlopen(f"https://raw.githubusercontent.com/{repo}/{branch}/{path}", timeout=60) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def gh_headers() -> dict:
    """GitHub API headers. Set GITHUB_TOKEN (any read-only token) to lift the 60 requests/hour limit for
    unauthenticated calls; the token is only sent to api.github.com and never printed."""
    h = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        h["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    return h


def listdir(repo: str, branch: str, path: str) -> list[dict]:
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/contents/{path}?ref={branch}",
                                 headers=gh_headers())
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def jsonb_text(v) -> str:
    """Postgres jsonb::text rendering: keys ordered by (length, bytes), ', ' and ': ' separators."""
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: (len(kv[0].encode()), kv[0].encode()))
        return "{" + ", ".join(f"{json.dumps(k, ensure_ascii=False)}: {jsonb_text(x)}" for k, x in items) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(jsonb_text(x) for x in v) + "]"
    return json.dumps(v, ensure_ascii=False)


def row_hash(r: dict) -> str:
    at = datetime.fromisoformat(str(r["at"]).replace(" ", "T")).astimezone(timezone.utc)
    parts = [r["prev_hash"], r["project_id"], r["seal2_commitment"], str(r["seed"]), str(r["attempt"]), r["event"],
             r.get("outcome") or "", jsonb_text(r["infra_evidence"]) if r.get("infra_evidence") is not None else "",
             r.get("provider_job_id") or "", at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")]
    parts += [x for x in (r.get("result_sha256"), r.get("observed_image")) if x is not None]  # concat_ws skips NULLs
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def ots_digest_ok(ots: bytes, commitment: str) -> bool | None:
    """True/False if the OTS proof commits to this digest; None if the opentimestamps library is missing."""
    try:
        from opentimestamps.core.serialize import BytesDeserializationContext
        from opentimestamps.core.timestamp import DetachedTimestampFile
    except ImportError:
        return None
    dtf = DetachedTimestampFile.deserialize(BytesDeserializationContext(ots))
    return dtf.file_digest == bytes.fromhex(commitment)


# Review F3 / second review #7: schema v1 (operator-drawn salt) is accepted ONLY for projects whose Seal-1
# was timestamped before archlab-wf-8 went live. Every RFC 3161 genTime of the Seal-1 commitment must
# precede this; a "v1" Seal-1 stamped later is a downgrade and fails.
# >>> SET AT MERGE to the archlab-wf-8 deploy time (UTC). tests/test_review_fixes.py requires a valid
# >>> ISO timestamp with a zone that is not earlier than 2026-11-16T13:00Z.
V1_CUTOVER_UTC = "2026-11-17T00:00:00+00:00"  # wf-8 (v2 seals) deployed before this; no v1 seal is made after it
TSA_NAMES = ("digicert", "sectigo", "freetsa")


def stage_file_problems(st: str, names: set[str], listed_tsas: set[str]) -> list[str]:
    """Review F1: only the known proof files may exist for a stage, and every TSA reply present must be the
    one commit.json lists (no extra or withheld stamps to pick an anchor from)."""
    allowed = {f"{st}.commit.json", f"{st}.ots", f"{st}.btc.ots"} | {f"{st}.{t}.tsr" for t in TSA_NAMES}
    if st in ("seal-1", "seal-2"):
        allowed.add(f"{st}.rekor.json")
    mine = {n for n in names if n.startswith(st + ".")}
    out = [f"{st}: unexpected proof file {n}" for n in sorted(mine - allowed)]
    present = {n[len(st) + 1:-4] for n in mine if n.endswith(".tsr")}
    if present != set(listed_tsas):
        out.append(f"{st}: TSA replies present {sorted(present)} differ from those commit.json lists {sorted(listed_tsas)}")
    return out


def relay_signatures(rnd: int) -> dict[str, str]:
    """Only used when py_ecc is missing (then reported as a NOTE, never as verified)."""
    return beacon.relay_signatures(rnd)


def rekor_search(public_pem: str) -> list[str]:
    from sealkit import rekor
    return rekor.search_by_public_key(public_pem)


def rekor_get_many(uuids: list[str]) -> dict:
    from sealkit import rekor
    return rekor.get_entries(uuids)


def _api(repo: str, path: str) -> dict:
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/{path}", headers=gh_headers())
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def ledger_index_files(repo: str, br: str) -> dict:
    """Fourth review #7: every file under rekor-index/ ({path: bytes}). The tree is listed with the git trees
    API (recursive); if GitHub truncates it, each rekor-index/<aa>/ subtree is listed on its own. Contents
    come from raw.githubusercontent.com (not API rate-limited)."""
    root = _api(repo, f"git/trees/{br}")
    sub = [t for t in root.get("tree", []) if t.get("path") == "rekor-index" and t.get("type") == "tree"]
    if root.get("truncated") and not sub:
        raise RuntimeError("ledger root tree listing truncated")
    if not sub:
        return {}
    t = _api(repo, f"git/trees/{sub[0]['sha']}?recursive=1")
    paths = []
    if not t.get("truncated"):
        paths = [f"rekor-index/{x['path']}" for x in t.get("tree", []) if x.get("type") == "blob"]
    else:
        for d in _api(repo, f"git/trees/{sub[0]['sha']}").get("tree", []):
            if d.get("type") != "tree":
                continue
            st = _api(repo, f"git/trees/{d['sha']}")
            if st.get("truncated"):
                raise RuntimeError(f"ledger index subtree {d['path']} listing truncated")
            paths += [f"rekor-index/{d['path']}/{x['path']}" for x in st.get("tree", []) if x.get("type") == "blob"]
    out = {}
    for p in paths:
        b = fetch(repo, br, p)
        if b is None:
            raise RuntimeError(f"{p} listed but not readable")
        out[p] = b
    return out


def rekor_checks(pid: str, s1: dict, s2: dict | None, c1: str, c2: str | None, gen1: dict, *, index_files,
                 now: int | None = None, search=None, get_many=None) -> tuple[list[tuple], dict]:
    """Reviews 2-4: the operator-key audit (sealkit.rekor.audit) for this project, run for EVERY v2 project
    whatever its verdict. Returns the checks and info (see rekor.audit) plus "round_time"."""
    try:
        from sealkit import rekor
        rekor.log_id()
    except ImportError:
        return [(False, "Rekor entries not checked: pip install cryptography")], {}
    kp = rekor.operator_key_problems()
    if kp:
        return [(False, "; ".join(kp))], {}
    sha = (s1.get("rekor_log") or {}).get("operator_key_sha256")
    k = rekor.operator_key(sha) if sha else None
    times = [datetime.fromisoformat(x) for x in gen1.values()]
    ok_key = k is not None and bool(times) and all(
        (cur := rekor.current_key_at(t)) is not None and rekor.key_sha256(cur["public_key_pem"]) == sha for t in times)
    out = [(ok_key, "Seal-1 names the pinned operator key that was current when Seal-1 was timestamped")]
    if not ok_key:
        return out, {}
    now = int(now if now is not None else datetime.now(timezone.utc).timestamp())
    rule = s1["eval_salt_rule"]
    rnd = (s2 or {}).get("beacon_round")
    if s2 is not None and type(rnd) is not int:
        return out + [(False, "seal-2 names no beacon_round")], {}
    rt = beacon.round_time(rnd, rule) if rnd is not None else now
    if index_files is None:
        return out + [(False, "the ledger index (rekor-index/) could be listed and read")], {}
    checks, info = rekor.audit(
        pid, seal1_key_sha=sha, seal1_commitment=c1, seal2_commitment=c2, beacon_round=rnd, round_time=rt,
        seal1_deadline=(rt - rule["delay_s"] - rule["margin_s"]) if rnd is not None else None,
        index_files=index_files, search=search or rekor_search, get_entries=get_many or rekor_get_many)
    good = all(st is not False for st, _ in checks)
    return out + checks, {**info, "seal2_time": info.get("seal2_time") if good else None, "round_time": rt}


def _ledger_stage(repo: str, br: str, base: str, st: str) -> tuple[str | None, list[str]]:
    """(commitment, problems) of a stage's ledger record: commit.json + at least two RFC 3161 replies that
    verify over it, each under its own TSA root. (None, []) when the stage was never sealed."""
    com = fetch(repo, br, f"{base}/{st}.commit.json")
    if com is None:
        return None, []
    c = json.loads(com).get("commitment", "")
    n = 0
    for name in TSA_NAMES:
        tsr = fetch(repo, br, f"{base}/{st}.{name}.tsr")
        if tsr is not None:
            try:
                rfc3161_verify(tsr, c, tsa=name)
                n += 1
            except Exception:  # noqa: BLE001
                pass
    return c, ([] if n >= 2 else [f"{st}: {n} RFC 3161 timestamps verify (need 2)"])


def _revealed(repo: str, br: str, base: str, st: str, commitment: str) -> tuple[dict | None, list[str]]:
    rev = fetch(repo, br, f"{base}/reveal/seals/{st}.json")
    if rev is None:
        return None, []
    rv = json.loads(rev)
    c = hashlib.sha256(bytes.fromhex(rv["salt_hex"]) + canonical(rv["doc"])).hexdigest()
    return rv["doc"], ([] if c == commitment else [f"revealed {st} does not reproduce its ledger commitment"])


def sibling_checks(repo: str, br: str, siblings: dict, now: int) -> list[tuple]:
    """Every other project sealed before this project's round is VERIFIED from the ledger (Seal-1 and final
    records with their timestamps; revealed docs must reproduce them) and listed with its verdict.
    Final review #1: "has results" = a decision record with two verifying TSA timestamps (each under its own
    root) that the project's final commits to. A project that reached Seal-2 without that is listed loudly
    (abandoning a run and re-running elsewhere cannot be prevented, so it is made public); a private one
    with a timestamped decision whose link to the final is not revealed is listed separately."""
    from sealkit import rekor
    out, reached, private_results = [], [], []
    for p, sib in sorted(siblings.items()):
        try:
            status, msg, flag = _one_sibling(repo, br, p, sib, now, rekor.IN_PROGRESS_DAYS)
        except (ValueError, KeyError, TypeError, AttributeError) as e:  # malformed ledger JSON: FAIL, not a crash
            status, msg, flag = False, f"earlier project {p}: unreadable ledger record ({type(e).__name__}: {e})", None
        out.append((status, msg))
        if flag == "reached":
            reached.append(p)
        elif flag == "private":
            private_results.append(p)
    if reached:
        out.append((None, f"REACHED SEAL-2 WITHOUT RESULTS ({len(reached)}): {', '.join(reached)} - sealed an instrument "
                          "before this project's round and published no verified decision its final commits to"))
    if private_results:
        out.append((None, f"REACHED SEAL-2, RESULTS PRIVATE ({len(private_results)}): {', '.join(private_results)} - "
                          "a timestamped decision record exists; its link to the (unrevealed) final is not shown"))
    return out


def _one_sibling(repo: str, br: str, p: str, sib: dict, now: int, window_days: int) -> tuple:
    base, probs = f"projects/{p}", []
    c1, pr = _ledger_stage(repo, br, base, "seal-1")
    probs += pr
    if c1 is None or c1 != sib.get("seal1_commitment"):
        probs.append("ledger Seal-1 commitment missing or not the one its Rekor statement logs")
    else:
        probs += _revealed(repo, br, base, "seal-1", c1)[1]
    cf, pr = _ledger_stage(repo, br, base, "final")
    probs += pr
    doc = None
    if cf is None:
        t = sib.get("seal1_time") or 0
        if t > now - window_days * 86400:
            verdict = "in progress (no final record yet)"
        else:
            verdict = "no final record"
            probs.append(f"no final record {window_days} days after Seal-1")
    else:
        doc, pr = _revealed(repo, br, base, "final", cf)
        probs += pr
        verdict = ((doc.get("verdict") or "?") + (f" ({doc['qualifier']})" if doc.get("qualifier") else "")
                   if doc else "sealed, private (not revealed)")
    flag = None
    if sib.get("has_seal2") or fetch(repo, br, f"{base}/seal-2.commit.json") is not None:
        try:
            cd, pr = _ledger_stage(repo, br, base, "decision")
        except (ValueError, KeyError, TypeError, AttributeError):
            cd, pr = None, ["unreadable"]
        if cd is None or pr or (doc is not None and (doc.get("commitments") or {}).get("decision") != cd):
            flag = "reached"
        elif doc is None:
            flag = "private"
    when = datetime.fromtimestamp(sib["seal1_time"], timezone.utc).isoformat() if sib.get("seal1_time") else "?"
    status = None if (not probs and verdict.startswith("in progress")) else not probs
    return status, f"earlier project {p} (Seal-1 {when}): {verdict}" + (f" - {'; '.join(probs)}" if probs else ""), flag




def eval_salt_checks(s1: dict, s2: dict | None, bdoc: dict | None, seal2_commitment: str | None,
                     revealed_salt: int | None, seal1_gen_times: dict, seal2_gen_times: dict,
                     rekor_time: int | None, relay_check=None) -> list[tuple]:
    """Check 6, by Seal-1 schema version (status True/False, or None = NOTE). v1: only for a Seal-1 stamped
    before V1_CUTOVER_UTC; the core drew the salt and Seal-1 holds its hash. v2: the salt is derived from
    Seal-2 + the drand round Seal-2 names (sealkit.beacon); a v2 project without a beacon record fails."""
    try:
        v2 = beacon.uses_beacon(s1)
    except beacon.BeaconError as e:
        return [(False, f"seal-1: {e}")]
    if not v2:
        cut = datetime.fromisoformat(V1_CUTOVER_UTC)
        late = {n: g for n, g in seal1_gen_times.items() if not datetime.fromisoformat(g) < cut}
        out = [(bool(seal1_gen_times) and not late,
                f"schema v1 (operator-drawn salt) allowed: Seal-1 timestamped before {V1_CUTOVER_UTC}"
                + (f" (stamped {late})" if late else ""))]
        if revealed_salt is not None:
            out.append((hashlib.sha256(int(revealed_salt).to_bytes(8, "big")).hexdigest()
                        == s1.get("hidden_eval_salt_sha256"), "hidden eval salt matches Seal-1 (schema v1)"))
        return out
    if bdoc is None or s2 is None:
        return [(False, "schema v2: the beacon record (eval salt source) is committed and revealed")]
    return beacon.verify_record(bdoc, seal1=s1, seal2=s2, seal2_commitment=seal2_commitment or "",
                                gen_times=seal2_gen_times, rekor_time=rekor_time, revealed_salt=revealed_salt,
                                relay_check=relay_check or relay_signatures)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("--ledger", default="thebotclub/archlab-ledger")
    ap.add_argument("--branch", default="master")
    a = ap.parse_args()
    pid, repo, br = a.project, a.ledger, a.branch
    fails, passes = [], 0

    def check(cond, msg: str) -> bool:
        nonlocal passes
        if cond is None:  # a NOTE: shown, never counted as verified
            print("  NOTE " + msg)
            return False
        print(("  OK   " if cond else "  FAIL ") + msg)
        if cond:
            passes += 1
        else:
            fails.append(msg)
        return bool(cond)

    base = f"projects/{pid}"
    print(f"ArchLab verify {pid} (ledger {repo}@{br})")
    # FAIL CLOSED (second review N-H1): the final record decides which stages MUST be revealed and checked.
    fin_rev = fetch(repo, br, f"{base}/reveal/seals/final.json")
    if not check(fin_rev is not None, "the project's final record is revealed (published projects only)"):
        print("VERIFICATION FAILED: nothing to verify")
        return 1
    fin = json.loads(fin_rev)["doc"]
    coms = fin.get("commitments") or {}
    # second review #2: never VERIFIED for a final record that leaves stages out. Seal-1 always; a verdict
    # computed from results also needs Seal-2, the decision record and a non-empty launch log (+ beacon, v2).
    from_results = fin.get("verdict") in ("SUPPORTED", "REFUTED") or fin.get("mechanical_verdict") is not None
    for k in ("seal-1",) + (("seal-2", "decision") if from_results else ()):
        check(bool(coms.get(k)), f"the final record commits to {k}"
              + (" (required: the verdict comes from results)" if k != "seal-1" else " (always required)"))
    required = ["final"] + [k for k in ("seal-1", "seal-2", "beacon", "decision") if coms.get(k)]
    stages, docs, gen_times = {}, {}, {}
    try:
        names = {f["name"] for f in listdir(repo, br, base) if f.get("type") == "file"}
    except Exception as e:  # noqa: BLE001
        names = None
        check(False, f"ledger directory {base} listed (needed to see every proof file): {e}")
    for st in required:
        rev = fetch(repo, br, f"{base}/reveal/seals/{st}.json")
        com = fetch(repo, br, f"{base}/{st}.commit.json")
        if not check(rev is not None and com is not None, f"{st}: revealed doc and ledger commitment both present"):
            continue
        rv, cm = json.loads(rev), json.loads(com)
        c = hashlib.sha256(bytes.fromhex(rv["salt_hex"]) + canonical(rv["doc"])).hexdigest()
        check(c == rv["commitment"] == cm["commitment"], f"{st}: revealed doc + salt reproduce the ledger commitment {c[:16]}")
        listed = {n for n in (cm.get("proofs") or {}) if n != "ots"}
        if names is not None:
            for p in stage_file_problems(st, names, listed):
                check(False, p)
        n_tsa, gen_times[st] = 0, {}
        for name in TSA_NAMES:
            tsr = fetch(repo, br, f"{base}/{st}.{name}.tsr")
            if tsr is None:
                continue
            try:
                rfc3161_verify(tsr, cm["commitment"], tsa=name)  # only that TSA's own pinned root
                gen_times[st][name] = rfc3161_inspect(tsr)["gen_time"]
                n_tsa += 1
                print(f"  OK   {st}: {name} RFC 3161 timestamp verifies ({gen_times[st][name]})")
            except Exception as e:  # noqa: BLE001
                check(False, f"{st}: {name} timestamp: {e}")
        check(n_tsa >= 2, f"{st}: {n_tsa} independent RFC 3161 timestamps verify (need 2)")
        ots = fetch(repo, br, f"{base}/{st}.ots")
        if check(ots is not None, f"{st}: OpenTimestamps proof present"):
            r = ots_digest_ok(ots, cm["commitment"])
            if r is None:
                print(f"  NOTE {st}: OTS digest not checked (pip install opentimestamps-client to check it)")
            else:
                check(r, f"{st}: OpenTimestamps proof commits to the same digest")
        stages[st], docs[st] = cm["commitment"], rv["doc"]
    s1, s2, dec = docs.get("seal-1"), docs.get("seal-2"), docs.get("decision")
    check(all(fin["commitments"].get(k) == stages.get(k) for k in required if k != "final"),
          f"final chains to every committed stage; final verdict {fin.get('verdict')}"
          + (f" ({fin['qualifier']})" if fin.get("qualifier") else ""))
    if s2:
        check(s2.get("seal1_commitment") == stages.get("seal-1"), "seal-2 chains to seal-1")
    v2 = False
    if s1:
        try:
            v2 = beacon.uses_beacon(s1)
        except beacon.BeaconError as e:
            check(False, f"seal-1: {e}")
    if s1 and s2:  # review F3: the published seals must satisfy the schema they claim (v2: determinism, round)
        try:
            validate_seal1(json.loads(json.dumps(s1)))
            validate_seal2(json.loads(json.dumps(s2)), s1, stages.get("seal-1"))
            check(True, f"seal-1 and seal-2 satisfy schema v{2 if v2 else 1}"
                  + (f" (determinism class {s2['determinism']['class']})" if v2 else ""))
        except SealError as e:
            check(False if v2 else None, f"seal schema v{2 if v2 else 1}: {e}"
                  + ("" if v2 else " (v1 seal made by an older core; not counted)"))
    rekor_time = None
    if v2:  # third review #1: the operator-key audit runs for EVERY v2 project, whatever the final verdict says
        try:
            index_files = ledger_index_files(repo, br)
        except Exception as e:  # noqa: BLE001
            print(f"  NOTE ledger index listing failed: {e}")
            index_files = None
        now = int(datetime.now(timezone.utc).timestamp())
        rchecks, info = rekor_checks(pid, s1, s2, stages.get("seal-1") or "", stages.get("seal-2"),
                                     gen_times.get("seal-1") or {}, index_files=index_files, now=now)
        for ok, msg in rchecks:
            check(ok, msg)
        if info.get("siblings") is not None:  # fourth review #1: earlier projects, verified and listed
            for ok, msg in sibling_checks(repo, br, info["siblings"], now):
                check(ok, msg)
        rekor_time = info.get("seal2_time")
        # a run cannot hide behind a STOPPED/ERROR final: evidence of later stages makes them required
        later = {st for st in ("seal-2", "beacon", "decision")
                 if names is not None and any(n.startswith(st + ".") for n in names)}
        if info.get("has_seal2_statement"):
            later.add("seal-2")
        for st in sorted(later):
            check(bool(coms.get(st)), f"the final record commits to {st} (the ledger/Rekor shows this project "
                                      f"reached {st})")
    if v2 and from_results:
        check(bool(coms.get("beacon")), "the final record commits to the beacon (required: v2 verdict from results)")
    log = fetch(repo, br, f"{base}/reveal/launch-log.json")
    n_committed = int((fin.get("launch_log") or {}).get("rows") or 0)
    rows = json.loads(log)["rows"] if log else []
    for r in rows:
        r.setdefault("project_id", pid)
    if from_results:
        check(n_committed > 0 and bool(rows), "a verdict from results has a non-empty, revealed launch log")
    if n_committed or rows:
        check(log is not None, "launch log revealed")
        bad = [r["id"] for r in rows if row_hash(r) != r["row_hash"]]
        check(not bad and bool(rows), f"launch log: all {len(rows)} row hashes recompute" + (f" (bad rows {bad})" if bad else ""))
        check([r["row_hash"] for r in rows] == fin["launch_log"]["row_hashes"], "launch log rows are exactly the ones the final record committed")
        ids = [r["id"] for r in rows]
        check(ids == sorted(ids), "launch log rows are in chain order")
    if s1 and v2 and not s2:
        print("  NOTE schema v2 project ended before Seal-2: no evaluation salt ever existed")
    elif s1 and v2 and not docs.get("beacon") and not from_results and not rows:
        print("  NOTE schema v2 project ended after Seal-2 but before its beacon: no run ever got a salt")
    elif s1:
        salt = fetch(repo, br, f"{base}/reveal/eval-salt.json")
        sv = int(json.loads(salt)["salt"]) if salt is not None else None
        check(salt is not None, "hidden eval salt revealed")
        for ok, msg in eval_salt_checks(s1, s2, docs.get("beacon"), stages.get("seal-2"), sv,
                                        gen_times.get("seal-1") or {}, gen_times.get("seal-2") or {}, rekor_time):
            check(ok, msg)
        if v2 and docs.get("beacon") and not from_results and not dec:  # fourth review #5: visible, not a failure
            print("  NOTE STOPPED AFTER ITS EVALUATION SALT WAS KNOWN: the beacon fixed the salt but no results "
                  "were decided")
    if dec:
        check(dec.get("seal1_commitment") == stages.get("seal-1") and dec.get("seal2_commitment") == stages.get("seal-2"),
              "decision chains to seal-1 and seal-2")
        script = fetch(repo, br, f"{base}/reveal/decision.py")
        djson = fetch(repo, br, f"{base}/reveal/decision.json")
        check(script is not None and s1 is not None and hashlib.sha256(script).hexdigest() == s1["decision"]["sha256"],
              "decision.py is the script Seal-1 committed to")
        check(djson is not None and hashlib.sha256(djson).hexdigest() == dec.get("decision_json_sha256"),
              "decision.json is the one the decision record committed to")
        if djson is not None:
            check(json.loads(djson).get("verdict") == dec["verdict"], "decision.json verdict equals the committed verdict")
        logged = {str(r["seed"]): r["result_sha256"] for r in rows
                  if r["event"] == "outcome" and r.get("outcome") in ("ok", "failed")}
        check(set(logged) == set(dec["results"]), "the decision used exactly the results the launch log recorded")
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td) / "results"
            rd.mkdir()
            for seed, r in dec["results"].items():
                b = fetch(repo, br, f"{base}/reveal/results/{seed}/result.json")
                if not check(b is not None, f"result {seed} revealed"):
                    continue
                h = hashlib.sha256(b).hexdigest()
                check(h == r["sha256"] == logged.get(seed), f"result {seed}: hash matches decision record and launch log")
                (rd / seed).mkdir()
                (rd / seed / "result.json").write_bytes(b)
            if script is not None:
                sp = Path(td) / "decision.py"
                sp.write_bytes(script)
                apath = Path(td) / "attempts.json"
                apath.write_text(json.dumps([{k: r.get(k) for k in ("seed", "attempt", "outcome")} for r in rows
                                             if r["event"] == "launch"]))
                p = subprocess.run([sys.executable, "-I", str(sp), str(rd), str(apath)], capture_output=True, text=True,
                                   timeout=600)
                try:
                    v = json.loads(p.stdout)["verdict"]
                except Exception:  # noqa: BLE001
                    v = f"script failed: {p.stderr[-200:]}"
                check(v == dec["verdict"], f"re-running the sealed decision script gives {v} (committed: {dec['verdict']})")
    ok = not fails and passes > 0
    print(("VERIFIED" if ok else f"VERIFICATION FAILED ({len(fails)} check(s))") + f" - {passes} checks passed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
