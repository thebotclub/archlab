"""Third adversarial review of the verifiability branch: the reviewer's proof-of-concept attacks (ported from
the review's test_poc.py, now with assertions) plus one regression test per finding. Each PoC test failed on
0c85b2f (the attack verified, or an honest project was blocked) and passes after the fixes. Offline."""
import base64
import hashlib
import json
from pathlib import Path

import pytest

import test_review_fixes as rf
import test_verifiability as tv
from sealkit import rekor
from test_verifiability import decision_script  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def setup(monkeypatch):
    monkeypatch.setattr(rekor, "REKOR_PUBLIC_KEY_PEM", tv.TEST_REKOR_PUB)
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", tv.OP_KEYS)


def malleated_entry(orig_entry, t):
    """A third party re-encodes a published entry's ECDSA signature as (r, n - s): still valid, new body,
    new UUID, same statement hash. No private key needed."""
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    body = json.loads(base64.b64decode(orig_entry["body"]))
    r, s = decode_dss_signature(base64.b64decode(body["spec"]["signature"]["content"]))
    body["spec"]["signature"]["content"] = base64.b64encode(encode_dss_signature(r, n - s)).decode()
    raw = json.dumps(body).encode()
    leaf = hashlib.sha256(b"\x00" + raw).digest()
    e = {"body": base64.b64encode(raw).decode(), "integratedTime": t, "logID": rekor.log_id(tv.TEST_REKOR_PUB),
         "logIndex": 9}
    payload = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
    note = f"rekor.test - 1\n1\n{base64.b64encode(leaf).decode()}\n"
    sig_line = "— rekor.test " + base64.b64encode(b"\0\0\0\0" + tv._sign(tv.TEST_REKOR_PRIV, note.encode())).decode()
    e["verification"] = {"signedEntryTimestamp": base64.b64encode(tv._sign(tv.TEST_REKOR_PRIV, payload)).decode(),
                         "inclusionProof": {"logIndex": 0, "treeSize": 1, "rootHash": leaf.hex(), "hashes": [],
                                            "checkpoint": note + "\n" + sig_line + "\n"}}
    return "cd" * 8 + leaf.hex(), e


def _bls():
    pytest.importorskip("py_ecc")


# ---------------------------------------------------------------- PoC 1 (#4): malleated duplicate is not an orphan
def test_poc1_third_party_malleated_duplicate_does_not_block(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    rec = json.loads(files[f"projects/{pid}/seal-2.rekor.json"])
    u, e = malleated_entry(rec["entry"], tv.REKOR_T + 1)
    assert u != rec["uuid"] and not rekor.verify_entry(u, e)
    files["_uuids"].append(u)
    files.setdefault("_orphans", {})[u] = e
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out  # was: FAIL (a third party could block any project)
    assert "(0 found)" in out
    # negative control: a NEW statement (not a re-encoding) before the round still fails
    u2, e2 = tv.fake_rekor_entry(tv.stmt_auto("seal-2", pid, "9" * 64, tv.R1), tv.REKOR_T + 1)
    files["_uuids"].append(u2)
    files["_orphans"][u2] = e2
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1


# ---------------------------------------------------------------- PoC 3 (#1): a STOPPED final cannot hide a run
def test_poc3_ran_project_presented_as_stopped(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)

    def mutate(d):
        d["verdict"] = "STOPPED"
        for k in ("seal-2", "beacon", "decision"):
            d["commitments"].pop(k)
    rf._rewrite_final(files, pid, mutate)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "VERIFIED -" not in out  # was: VERIFIED
    assert "FAIL the final record commits to seal-2 (the ledger/Rekor shows this project reached seal-2)" in out
    assert "FAIL the final record commits to beacon" in out and "FAIL the final record commits to decision" in out


def test_r3_stopped_before_seal2_still_verifies(decision_script, monkeypatch, capsys):
    """Positive control for #1: a v2 project that genuinely stopped after Seal-1 has no later evidence."""
    _bls()
    pid, files, gen = rf._project(decision_script)
    for name in [p for p in files if p.startswith(f"projects/{pid}/") and p.split("/")[-1].split(".")[0]
                 in ("seal-2", "beacon", "decision")]:
        files.pop(name)
    files["_uuids"] = [json.loads(files[f"projects/{pid}/seal-1.rekor.json"])["uuid"]]

    def mutate(d):
        d["verdict"] = "STOPPED"
        for k in ("seal-2", "beacon", "decision"):
            d["commitments"].pop(k)
    rf._rewrite_final(files, pid, mutate)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out
    assert "no Seal-2 statement exists for this project" in out


# ---------------------------------------------------------------- PoC 4 (#3): decoy sibling projects
def test_poc4_decoy_sibling_projects_fail(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    for i in range(5):
        stmt = tv.stmt_auto("seal-2", f"p-decoy{i}", f"{i}" * 64, tv.R1)
        u, e = tv.fake_rekor_entry(stmt, tv.REKOR_T)
        files[f"projects/p-decoy{i}/seal-2.rekor.json"] = json.dumps(
            {"uuid": u, "entry": e, "statement": stmt.decode()}).encode()
        files["_uuids"].append(u)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1, out  # was: VERIFIED
    assert "p-decoy0 (0 published Seal-1)" in out


def add_sibling(files, p, *, c1="8" * 64, t=None, final=None, reveal=False, seal2=False, decision=False,
                ledger_c1=None):
    """Another project in the fake ledger: its Seal-1 statement (published) + ledger records."""
    from sealkit.commitment import commit
    t = tv.REKOR_T1 if t is None else t
    stmt = tv.stmt_auto("seal-1", p, c1)
    u, e = tv.fake_rekor_entry(stmt, t)
    files[f"projects/{p}/seal-1.rekor.json"] = json.dumps({"uuid": u, "entry": e, "statement": stmt.decode()}).encode()
    files["_uuids"].append(u)

    def stage(st, c):
        files[f"projects/{p}/{st}.commit.json"] = json.dumps({"commitment": c}).encode()
        for tsa in ("digicert", "sectigo"):
            files[f"projects/{p}/{st}.{tsa}.tsr"] = f"{st}|{tsa}".encode()
    stage("seal-1", ledger_c1 or c1)
    if seal2:
        s2 = tv.stmt_auto("seal-2", p, "9" * 64, tv.R1)
        u2, e2 = tv.fake_rekor_entry(s2, t + 60)
        files[f"projects/{p}/seal-2.rekor.json"] = json.dumps({"uuid": u2, "entry": e2, "statement": s2.decode()}).encode()
        files["_uuids"].append(u2)
        stage("seal-2", "9" * 64)
    if decision:
        stage("decision", "d" * 64)
    if final is not None:
        cf, salt = commit(final)
        stage("final", cf)
        if reveal:
            files[f"projects/{p}/reveal/seals/final.json"] = json.dumps(
                {"stage": "final", "commitment": cf, "salt_hex": (salt if reveal is True else b"\x07" * 32).hex(),
                 "doc": final}).encode()


def test_r4_earlier_projects_are_verified_and_listed(decision_script, monkeypatch, capsys):
    """Fourth review #1: every project sealed before this round is verified from the ledger and listed with
    its verdict; one that never published a final record (after 30 days) fails this project."""
    _bls()
    pid, files, gen = rf._project(decision_script)
    add_sibling(files, "p-sib")
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)  # verifier's clock: today, > 30 days later
    assert rc == 1 and "FAIL earlier project p-sib" in out and "no final record 30 days after Seal-1" in out
    add_sibling(files, "p-sib", final={"kind": "final", "verdict": "REFUTED"})
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out
    assert "OK   earlier project p-sib" in out and "sealed, private (not revealed)" in out
    add_sibling(files, "p-sib", final={"kind": "final", "verdict": "REFUTED"}, reveal=True)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0 and "earlier project p-sib" in out and ": REFUTED" in out
    # negative controls: a revealed final that does not reproduce its commitment; a ledger Seal-1 that is
    # not the commitment its Rekor statement logged
    add_sibling(files, "p-sib", final={"kind": "final", "verdict": "REFUTED"}, reveal="bad salt")
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "revealed final does not reproduce its ledger commitment" in out
    add_sibling(files, "p-sib", final={"kind": "final", "verdict": "REFUTED"}, ledger_c1="6" * 64)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "not the one its Rekor statement logs" in out


def test_r4_reached_seal2_without_results_is_listed_loudly(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    add_sibling(files, "p-rerun", seal2=True, final={"kind": "final", "verdict": "STOPPED"})
    add_sibling(files, "p-done", c1="5" * 64, seal2=True, decision=True, final={"kind": "final", "verdict": "SUPPORTED"})
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out  # visible, not a failure of this project
    assert "NOTE REACHED SEAL-2 WITHOUT RESULTS (1): p-rerun" in out


def test_r4_in_progress_sibling_is_a_note(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    add_sibling(files, "p-young")
    v = tv._verify_mod()
    monkeypatch.setattr(v, "fetch", lambda repo, br, path: files.get(path))
    monkeypatch.setattr(v, "rfc3161_verify", lambda tsr, c, tsa=None: None)
    sib = {"p-young": {"seal1_commitment": "8" * 64, "seal1_time": tv.REKOR_T1, "has_seal2": False}}
    got = v.sibling_checks("r", "b", sib, now=tv.REKOR_T1 + 10 * 86400)
    assert got == [(None, got[0][1])] and "in progress" in got[0][1]
    got = v.sibling_checks("r", "b", sib, now=tv.REKOR_T1 + 40 * 86400)
    assert got[0][0] is False  # negative control: past the window




def test_r3_index_line_must_bind_project_to_its_path(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    stmt = tv.stmt_auto("seal-1", "p-other", "7" * 64)
    u, e = tv.fake_rekor_entry(stmt, tv.REKOR_T1)
    files["_uuids"].append(u)
    rf._with_index_extra(files, pid, [(f"projects/{pid}-alias/seal-1.rekor.json",
                                       {"uuid": u, "entry": e, "statement": stmt.decode()})])
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "does not belong to project p-other" in out


# ---------------------------------------------------------------- PoC 2 (#2): back-dated rotation
def test_poc2_backdated_rotation_candidates_rejected():
    priv_b, pub_b = rekor.new_keypair()
    vf = "2026-01-02T00:00:00+00:00"
    # the old form (a bare signature, no Rekor record) is no longer accepted
    keys = [dict(tv.OP_KEYS[0]), {"public_key_pem": pub_b, "valid_from": vf, "rotation_signature": "AAAA"}]
    assert rekor.operator_key_problems(keys)  # was: [] (any back-dated rotation passed)
    # a rotation logged AFTER its claimed valid_from (back-dated) fails
    late, _ = rf.rotated_keys(vf=vf, logged_at=int(rekor._epoch(vf)) + 3600, new=(priv_b, pub_b))
    assert any("back-dated" in p for p in rekor.operator_key_problems(late))


def test_r3_seal2_must_use_the_key_seal1_named(decision_script, monkeypatch, capsys):
    _bls()
    keys, new_priv = rf.rotated_keys(vf="2025-04-23T17:40:00+00:00")  # B valid shortly before Seal-2
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", keys)
    pid, files, gen = rf._project(decision_script)  # Seal-1 + Seal-2 signed with A (named by Seal-1)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "outside" in out  # A's Seal-2 entry lies after B's valid_from: drain before rotating
    stmt = json.loads(files[f"projects/{pid}/seal-2.rekor.json"])["statement"].encode()
    rf._replace_record(files, pid, "seal-2", stmt, tv.REKOR_T, priv=new_priv)  # Seal-2 signed by B instead
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "signed by the operator key Seal-1 names" in out


def test_r3_rotation_positive_control(decision_script, monkeypatch, capsys):
    _bls()
    keys, _ = rf.rotated_keys(vf="2026-01-01T00:00:00+00:00")  # B after this project finished
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", keys)
    pid, files, gen = rf._project(decision_script)
    files["_uuids"].append(keys[1]["rotation_record"]["uuid"])
    files.setdefault("_orphans", {})[keys[1]["rotation_record"]["uuid"]] = keys[1]["rotation_record"]["entry"]
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out


# ---------------------------------------------------------------- #5: honest orphans are impossible
def _step(name):
    from studio import workflow
    f = getattr(workflow, name)
    return getattr(f, "__wrapped__", f)


@pytest.fixture
def core(monkeypatch):
    """step_rekor_log with an in-memory operator chain, artefact store, ledger and Rekor."""
    from studio import ledger_push, objstore, workflow
    st = {"chain": [], "store": {}, "commits": [], "submits": [], "entries": {}, "time": tv.T1 - 600}
    s1 = {"_commitment": "1" * 64, "rekor_log": {"operator_key_sha256": rekor.key_sha256(tv.OP_PUB)}}
    s2 = {"_commitment": "2" * 64, "beacon_round": tv.R1}
    monkeypatch.setattr(workflow, "_seal_doc", lambda p, s: {"seal-1": s1, "seal-2": s2}[s])
    monkeypatch.setattr(workflow, "_operator_key", lambda: (tv.OP_PRIV, tv.OP_PUB))
    monkeypatch.setattr(workflow.time, "time", lambda: st["time"])
    monkeypatch.setattr(objstore, "load_artefact", lambda p, n: st["store"].get((p, n)))
    monkeypatch.setattr(objstore, "save_artefact", lambda p, n, b, ct: st["store"].__setitem__((p, n), b) or {"key": n})
    monkeypatch.setattr(ledger_push, "commit_files", lambda f, m: st["commits"].append(sorted(f)) or "c" * 40)
    monkeypatch.setattr(workflow.db, "event", lambda *a, **k: None)

    def q1(sql, *a):
        if "WHERE project_id=%s AND stage=%s" in sql:
            return next((r for r in st["chain"] if (r["project_id"], r["stage"]) == a), None)
        if "ORDER BY seq DESC" in sql:
            return st["chain"][-1] if st["chain"] else None
        raise AssertionError(sql)

    def q(sql, *a):
        assert sql.strip().startswith("INSERT INTO studio.operator_chain")
        seq, h, stmt, p, stage = a
        if not any(r["seq"] == seq or (r["project_id"], r["stage"]) == (p, stage) for r in st["chain"]):
            st["chain"].append({"seq": seq, "stmt_sha256": h, "statement": stmt, "project_id": p, "stage": stage})
        return []
    monkeypatch.setattr(workflow.db, "q1", q1)
    monkeypatch.setattr(workflow.db, "q", q)

    def submit(entry):  # Rekor: deterministic body -> the same entry on a resubmit (409 path)
        st["submits"].append(entry["spec"]["data"]["hash"]["value"])
        h = entry["spec"]["data"]["hash"]["value"]
        return dict([st["entries"][h]]) if h in st["entries"] else st["submit_fn"](entry)
    monkeypatch.setattr(rekor, "submit", submit)
    return st


def _entry_for(st, t, broken=False):
    def fn(entry):
        stmt = next(r["statement"] for r in st["chain"] if rekor.statement_sha256(r["statement"].encode())
                    == entry["spec"]["data"]["hash"]["value"]).encode()
        u, e = tv.fake_rekor_entry(stmt, t)
        if broken:
            e = dict(e, integratedTime=t + 1)  # its SET no longer matches
        st["entries"][entry["spec"]["data"]["hash"]["value"]] = (u, e)
        return {u: e}
    return fn


def test_r4_late_entry_is_published_then_late(core):
    """#3/#5: an entry Rekor integrated too late is still published (record + index file, one commit)."""
    core["submit_fn"] = _entry_for(core, tv.T1 - 10)
    out = _step("step_rekor_log")("p-hon", "seal-2")
    assert out["ok"] is False and out["late"] is True
    h = rekor.statement_sha256(core["chain"][0]["statement"].encode())
    assert core["commits"] == [sorted(["projects/p-hon/seal-2.rekor.json", rekor.index_path(h)])]


def test_r4_unverifiable_entry_is_never_indexed(core):
    """#4: an entry that does not verify is neither saved nor published."""
    core["submit_fn"] = _entry_for(core, tv.REKOR_T, broken=True)
    out = _step("step_rekor_log")("p-hon", "seal-2")
    assert out["ok"] is False and "does not verify" in out["error"]
    assert core["commits"] == [] and core["store"] == {}


def test_r4_crash_orphan_is_resubmitted_and_published_on_the_late_path(core):
    """#3: the core crashed after Rekor accepted the statement; when it resumes past the deadline it
    resubmits (409 = the same entry) and publishes, instead of returning 'late' and leaving an orphan."""
    core["submit_fn"] = _entry_for(core, tv.REKOR_T)
    _step("step_rekor_log")("p-hon", "seal-2")  # logged + published ...
    core["store"].clear()                          # ... but say the artefact was lost in the crash
    core["commits"].clear()
    core["time"] = tv.T1 - 30                      # resumed after the deadline
    out = _step("step_rekor_log")("p-hon", "seal-2")
    assert out["ok"] is True and len(core["commits"]) == 1 and len(set(core["submits"])) == 1
    # negative control: never allocated and past the deadline -> nothing is logged at all
    out = _step("step_rekor_log")("p-new", "seal-2")
    assert out["late"] is True and len(set(core["submits"])) == 1


def test_r4_chain_links_and_pending_link_published_first(core):
    """#6: statements carry (seq, prev); a pending link left by another project is published before a new
    one is allocated, so the published chain has no gaps."""
    core["submit_fn"] = _entry_for(core, tv.REKOR_T1)
    pending = tv.stmt_auto("seal-1", "p-prev", "e" * 64, seq=0)
    core["chain"].append({"seq": 0, "stmt_sha256": rekor.statement_sha256(pending), "statement": pending.decode(),
                          "project_id": "p-prev", "stage": "seal-1"})
    out = _step("step_rekor_log")("p-hon", "seal-1")
    assert out["ok"] is True
    assert core["commits"][0][0] == "projects/p-prev/seal-1.rekor.json"  # the pending link first
    mine = json.loads(core["chain"][1]["statement"])
    assert (mine["seq"], mine["prev"]) == (1, rekor.statement_sha256(pending))




def test_r3_core_refuses_seal2_after_rotation(monkeypatch):
    from studio import objstore, workflow
    pid = "p-rot"
    s1 = {"_commitment": "1" * 64, "rekor_log": {"operator_key_sha256": "0" * 64}}  # named another key
    s2 = {"_commitment": "2" * 64, "beacon_round": tv.R1}
    monkeypatch.setattr(workflow, "_seal_doc", lambda p, st: {"seal-1": s1, "seal-2": s2}[st])
    monkeypatch.setattr(workflow, "_operator_key", lambda: (tv.OP_PRIV, tv.OP_PUB))
    monkeypatch.setattr(workflow.time, "time", lambda: tv.T1 - 600)
    monkeypatch.setattr(objstore, "load_artefact", lambda p, n: None)
    monkeypatch.setattr(rekor, "submit", lambda entry: pytest.fail("must not log under a different key"))
    out = _step("step_rekor_log")(pid, "seal-2")
    assert out["late"] is True and "drain" in out["error"]


def test_r3_reconcile_tool_finds_and_matches_orphans():
    import sys as _s
    _s.path.insert(0, str(ROOT / "tools"))
    import reconcile_rekor as rr
    published = tv.stmt_auto("seal-1", "p-a", "a" * 64)
    up, ep = tv.fake_rekor_entry(published, tv.REKOR_T1)
    lost = tv.stmt_auto("seal-2", "p-a", "b" * 64, tv.R1)
    ul, el = tv.fake_rekor_entry(lost, tv.REKOR_T)
    foreign = tv.stmt_auto("seal-1", "p-x", "c" * 64)
    uf, ef = tv.fake_rekor_entry(foreign, tv.REKOR_T1)
    mal, em = malleated_entry(ep, tv.REKOR_T1 + 5)
    entries = {ul: el, uf: ef, mal: em}
    index = {"x": rekor.index_file("projects/p-a/seal-1.rekor.json",
                                   {"uuid": up, "entry": ep, "statement": published.decode()})}
    orphans = rr.find_orphans(index, lambda k: [up, ul, uf, mal], lambda us: {u: entries[u] for u in us})
    assert set(orphans) == {ul, uf}  # the malleated copy of a published statement is not an orphan
    rows = [{"stmt_sha256": rekor.statement_sha256(s), "statement": s.decode(), "project_id": "p-a", "stage": st}
            for s, st in ((published, "seal-1"), (lost, "seal-2"))]
    actions, unmatched = rr.plan(orphans, rr.candidates_from_chain(rows))
    assert [(p, r["uuid"]) for p, r in actions] == [("projects/p-a/seal-2.rekor.json", ul)]
    assert actions[0][1]["statement"] == lost.decode() and unmatched == [uf]




# ---------------------------------------------------------------- #7: Rekor batch retrieval
def test_r3_get_entries_batches_by_ten():
    calls = []

    def http(method, path, body=None):
        calls.append((method, path, len(body["entryUUIDs"])))
        return [{u: {"n": i}} for i, u in enumerate(body["entryUUIDs"])]
    got = rekor.get_entries([f"{i:064x}" for i in range(25)], http=http)
    assert len(got) == 25 and [c[2] for c in calls] == [10, 10, 5]
    assert {c[1] for c in calls} == {"/api/v1/log/entries/retrieve"}


# ---------------------------------------------------------------- #8: notes + key file permissions
def test_r3_unverifiable_search_hits_are_noted(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    rec = json.loads(files[f"projects/{pid}/seal-2.rekor.json"])
    body = json.loads(base64.b64decode(rec["entry"]["body"]))
    body["x"] = 1  # a different body under the same key, with the old (now invalid) SET
    raw = json.dumps(body).encode()
    bogus = dict(rec["entry"], body=base64.b64encode(raw).decode())
    leaf = hashlib.sha256(b"\x00" + raw).hexdigest()
    u = "ee" * 8 + leaf
    files["_uuids"].append(u)
    files.setdefault("_orphans", {})[u] = bogus
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert "NOTE 1 search hit(s) under the operator keys are not verifiable" in out


@pytest.mark.parametrize("mode,ok", [(0o100400, True), (0o100600, True), (0o100440, True), (0o100640, True), (0o100660, False), (0o100644, False), (0o100604, False)])
def test_r3_operator_key_file_permissions(tmp_path, monkeypatch, mode, ok):
    import os
    f = tmp_path / "op.pem"
    f.write_text(tv.OP_PRIV)
    real = os.stat
    monkeypatch.setattr(os, "name", "posix")
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: type("S", (), {"st_mode": mode})()
                        if str(p) == str(f) else real(p, *a, **k))
    if ok:
        rekor.load_operator_key(str(f))
    else:
        with pytest.raises(rekor.RekorError, match="world-accessible or group-writable"):
            rekor.load_operator_key(str(f))


# ---------------------------------------------------------------- fourth review #2: key windows
def test_r4_core_refuses_a_key_before_its_valid_from(tmp_path, monkeypatch):
    f = tmp_path / "op.pem"
    f.write_text(tv.OP_PRIV)
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", [dict(tv.OP_KEYS[0], valid_from="2999-01-01T00:00:00+00:00")])
    with pytest.raises(rekor.RekorError, match="not valid yet"):
        rekor.load_operator_key(str(f))


def test_r4_out_of_window_entry_of_another_project_is_only_a_note(decision_script, monkeypatch, capsys):
    """An entry under the old key after the rotation is invalid for whoever uses it, but must not block
    unrelated projects forever (it was a permanent global FAIL)."""
    _bls()
    keys, _ = rf.rotated_keys(vf="2026-01-01T00:00:00+00:00")
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", keys)
    pid, files, gen = rf._project(decision_script)
    late_under_a = tv.stmt_auto("seal-1", "p-stray", "4" * 64)
    u, e = tv.fake_rekor_entry(late_under_a, int(rekor._epoch("2026-02-01T00:00:00+00:00")))
    files["projects/p-stray/seal-1.rekor.json"] = json.dumps({"uuid": u, "entry": e, "statement": late_under_a.decode()}).encode()
    files["_uuids"].append(u)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out
    assert "NOTE 1 entry outside their key's validity window are invalid and ignored: seal-1 p-stray" in out


# ---------------------------------------------------------------- fourth review #5: honest stops are NOTEs
def test_r4_stopped_after_salt_known_is_a_loud_note(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    for p in [p for p in files if p.startswith(f"projects/{pid}/decision.")]:
        files.pop(p)

    def mutate(d):
        d["verdict"] = "STOPPED"
        d["commitments"].pop("decision")
    rf._rewrite_final(files, pid, mutate)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out
    assert "NOTE STOPPED AFTER ITS EVALUATION SALT WAS KNOWN" in out


# ---------------------------------------------------------------- fourth review #6: statement chain
def test_r4_chain_gap_and_fork_fail(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    s1 = json.loads(files[f"projects/{pid}/seal-1.rekor.json"])["statement"].encode()
    # gap: this project's Seal-2 claims seq 2, so link 1 is missing from the published chain
    s2 = json.loads(json.loads(files[f"projects/{pid}/seal-2.rekor.json"])["statement"])
    gap = rekor.statement("seal-2", pid, s2["seal2_commitment"], tv.R1, seq=2, prev=rekor.statement_sha256(s1))
    rf._replace_record(files, pid, "seal-2", gap, tv.REKOR_T)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "seq 1: 0 published statements" in out
    # fork: another project's statement published at this project's seq 1
    pid, files, gen = rf._project(decision_script)
    fork = tv.stmt_auto("seal-1", "p-fork", "3" * 64, seq=1, prev=rekor.statement_sha256(s1))
    u, e = tv.fake_rekor_entry(fork, tv.REKOR_T1 + 5)
    files["projects/p-fork/seal-1.rekor.json"] = json.dumps({"uuid": u, "entry": e, "statement": fork.decode()}).encode()
    files["_uuids"].append(u)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "seq 1: 2 published statements" in out


# ---------------------------------------------------------------- fourth review #7: per-statement index files
def test_r4_index_files_listed_by_tree_walk_with_truncation(monkeypatch):
    v = tv._verify_mod()
    calls = []
    trees = {
        "git/trees/master": {"tree": [{"path": "rekor-index", "type": "tree", "sha": "IDX"}], "truncated": False},
        "git/trees/IDX?recursive=1": {"tree": [], "truncated": True},
        "git/trees/IDX": {"tree": [{"path": "ab", "type": "tree", "sha": "AB"}, {"path": "cd", "type": "tree", "sha": "CD"}]},
        "git/trees/AB": {"tree": [{"path": "ab1.json", "type": "blob"}]},
        "git/trees/CD": {"tree": [{"path": "cd1.json", "type": "blob"}, {"path": "cd2.json", "type": "blob"}]},
    }
    monkeypatch.setattr(v, "_api", lambda repo, path: calls.append(path) or trees[path])
    monkeypatch.setattr(v, "fetch", lambda repo, br, p: p.encode())
    got = v.ledger_index_files("r", "master")
    assert sorted(got) == ["rekor-index/ab/ab1.json", "rekor-index/cd/cd1.json", "rekor-index/cd/cd2.json"]
    trees["git/trees/CD"]["truncated"] = True  # negative control: a truncated subtree is never silently partial
    with pytest.raises(RuntimeError, match="truncated"):
        v.ledger_index_files("r", "master")


def test_r4_index_file_must_sit_under_its_statement_hash(decision_script, monkeypatch, capsys):
    _bls()
    pid, files, gen = rf._project(decision_script)
    files["_index"] = tv.build_index(files)
    files["_auto_index"] = False
    k = next(iter(files["_index"]))
    files["_index"]["rekor-index/00/" + "0" * 64 + ".json"] = files["_index"].pop(k)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "not stored under its statement hash" in out
