"""Final targeted review (verifiability branch @816b7ae): the reviewer's PoCs (test_poc_r5.py) ported as
regression tests - both failed on 816b7ae - plus tests for the other fixes. Offline."""
import json

import pytest

import test_review3 as r3
import test_review_fixes as rf
import test_verifiability as tv
from sealkit import rekor
from test_review3 import setup  # noqa: F401  (autouse fixture: test Rekor key + operator keys)
from test_verifiability import decision_script  # noqa: F401  (fixture)


# ---------------------------------------------------------------- blocker 2: chain over all verified links
def test_poc_out_of_window_link_does_not_break_chain_for_unrelated_project(decision_script, monkeypatch, capsys):
    r3._bls()
    keys, _ = rf.rotated_keys(vf="2026-01-01T00:00:00+00:00")
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", keys)
    pid, files, gen = rf._project(decision_script)
    stray = rekor.statement("seal-1", "p-stray", "4" * 64, seq=0, prev=rekor.GENESIS_PREV)
    u, e = tv.fake_rekor_entry(stray, int(rekor._epoch("2026-02-01T00:00:00+00:00")))
    files["projects/p-stray/seal-1.rekor.json"] = json.dumps({"uuid": u, "entry": e, "statement": stray.decode()}).encode()
    files["_uuids"].append(u)
    o1 = json.loads(json.loads(files[f"projects/{pid}/seal-1.rekor.json"])["statement"])
    o2 = json.loads(json.loads(files[f"projects/{pid}/seal-2.rekor.json"])["statement"])
    n1 = rekor.statement("seal-1", pid, o1["seal1_commitment"], seq=1, prev=rekor.statement_sha256(stray))
    n2 = rekor.statement("seal-2", pid, o2["seal2_commitment"], tv.R1, seq=2, prev=rekor.statement_sha256(n1))
    rf._replace_record(files, pid, "seal-1", n1, tv.REKOR_T1)
    rf._replace_record(files, pid, "seal-2", n2, tv.REKOR_T)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out  # was: FAIL "seq 0: 0 published statements"
    assert "outside their key's validity window are invalid and ignored: seal-1 p-stray" in out
    # negative control: drop the stray link -> a real gap
    files.pop("projects/p-stray/seal-1.rekor.json")
    files["_orphans"][u] = e
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "seq 0: 0 published statements" in out


# ---------------------------------------------------------------- blocker 1: verified decision records
def test_poc_junk_decision_file_does_not_hide_reached_seal2(decision_script, monkeypatch, capsys):
    r3._bls()
    pid, files, gen = rf._project(decision_script)
    r3.add_sibling(files, "p-rerun", seal2=True, final={"kind": "final", "verdict": "STOPPED"}, reveal=True)
    files["projects/p-rerun/decision.commit.json"] = b"junk"
    for k in [k for k in files if k.startswith("projects/p-rerun/decision.") and k.endswith(".tsr")]:
        files.pop(k)
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert "REACHED SEAL-2 WITHOUT RESULTS (1): p-rerun" in out, "flag suppressed"


def test_r5_decision_needs_timestamps_and_the_final_must_commit_to_it(decision_script, monkeypatch, capsys):
    r3._bls()
    pid, files, gen = rf._project(decision_script)
    # a timestamped decision that the revealed final commits to: has results (not flagged)
    r3.add_sibling(files, "p-ok", seal2=True, decision=True, reveal=True,
                   final={"kind": "final", "verdict": "SUPPORTED", "commitments": {"decision": "d" * 64}})
    # a timestamped decision the revealed final does NOT commit to: flagged
    r3.add_sibling(files, "p-other", c1="3" * 64, seal2=True, decision=True, reveal=True,
                   final={"kind": "final", "verdict": "STOPPED", "commitments": {}})
    # private final + timestamped decision: listed as results private
    r3.add_sibling(files, "p-priv", c1="2" * 64, seal2=True, decision=True, final={"kind": "final", "verdict": "X"})
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out
    assert "REACHED SEAL-2 WITHOUT RESULTS (1): p-other" in out
    assert "REACHED SEAL-2, RESULTS PRIVATE (1): p-priv" in out
    # negative control: the decision of p-ok loses a timestamp -> flagged too
    files.pop("projects/p-ok/decision.sectigo.tsr")
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert "REACHED SEAL-2 WITHOUT RESULTS (2): p-ok, p-other" in out


def test_r5_malformed_sibling_record_is_a_fail_line_not_a_traceback(decision_script, monkeypatch, capsys):
    r3._bls()
    pid, files, gen = rf._project(decision_script)
    r3.add_sibling(files, "p-bad", final={"kind": "final", "verdict": "X"})
    files["projects/p-bad/final.commit.json"] = b"{not json"
    rc, out = rf._verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "FAIL earlier project p-bad: unreadable ledger record" in out


# ---------------------------------------------------------------- blocker 3: previous link always published
def test_r5_previous_link_republished_even_if_artefact_exists(r3core):
    """The previous link's local artefact exists but the ledger push never happened: allocation must still
    publish it (idempotent) before taking the next link."""
    core = r3core
    core["submit_fn"] = r3._entry_for(core, tv.REKOR_T1)
    prev = tv.stmt_auto("seal-1", "p-prev", "e" * 64, seq=0)
    core["chain"].append({"seq": 0, "stmt_sha256": rekor.statement_sha256(prev), "statement": prev.decode(),
                          "project_id": "p-prev", "stage": "seal-1"})
    u, e = tv.fake_rekor_entry(prev, tv.REKOR_T1)
    core["store"][("p-prev", "ledger/seal-1.rekor.json")] = json.dumps(
        {"uuid": u, "entry": e, "statement": prev.decode()}).encode()  # saved, never pushed (crash)
    out = r3._step("step_rekor_log")("p-hon", "seal-1")
    assert out["ok"] is True
    assert core["commits"][0] == sorted(["projects/p-prev/seal-1.rekor.json",
                                         rekor.index_path(rekor.statement_sha256(prev))])


def test_r5_stored_record_is_reverified_before_publishing(r3core):
    core = r3core
    core["submit_fn"] = r3._entry_for(core, tv.REKOR_T1)
    out = r3._step("step_rekor_log")("p-hon", "seal-1")
    assert out["ok"] is True
    (key, raw), = core["store"].items()
    rec = json.loads(raw)
    rec["entry"]["integratedTime"] += 1  # tampered local copy: its SET no longer verifies
    core["store"][key] = json.dumps(rec).encode()
    core["commits"].clear()
    out = r3._step("step_rekor_log")("p-hon", "seal-1")
    assert out["ok"] is False and "does not verify" in out["error"] and core["commits"] == []


@pytest.fixture
def r3core(monkeypatch):
    return r3.core.__wrapped__(monkeypatch)


# ---------------------------------------------------------------- minor: GITHUB_TOKEN
def test_r5_github_token_used_only_when_set(monkeypatch):
    v = tv._verify_mod()
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert "Authorization" not in v.gh_headers()
    monkeypatch.setenv("GITHUB_TOKEN", "t0k")
    assert v.gh_headers()["Authorization"] == "Bearer t0k"


def test_r5_migration_009_is_rerunnable():
    """The runner applies each file once (studio.schema_migrations) in one transaction; 009 is also safe
    to re-run by hand: every object is created IF NOT EXISTS / dropped IF EXISTS first."""
    sql = (tv.ROOT / "db" / "009_verifiability.sql").read_text()
    for stmt in [s.strip() for s in sql.split(";") if s.strip().upper().startswith(("CREATE TABLE", "CREATE UNIQUE INDEX"))]:
        assert "IF NOT EXISTS" in stmt.upper(), stmt[:80]
    for trig in [ln for ln in sql.splitlines() if ln.startswith("CREATE TRIGGER")]:
        name = trig.split()[2]
        assert f"DROP TRIGGER IF EXISTS {name}" in sql
    assert "DROP CONSTRAINT IF EXISTS seals_stage_check" in sql
