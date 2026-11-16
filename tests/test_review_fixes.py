"""Adversarial review of PR #21 (verifiability phase C): one block per finding, each with a negative control
(the input or the code change that must make the check fail). Offline."""
import copy
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data"


# ---------------------------------------------------------------- end-to-end helpers (tools/verify.py)
def _project(decision_script, version=2, pid="p-rf", **kw):
    import test_verifiability as tv
    gen = tv._gen_all(tv.GEN, tv.V1_GEN if version == 1 else {"digicert": tv._iso(tv.T1 - 4000),
                                                                "sectigo": tv._iso(tv.T1 - 3998)})
    s1 = tv._seal1(decision_script, version, pid)
    return pid, tv._ledger(pid, s1, decision_script.read_bytes(), gen, **kw), gen


def _verify(monkeypatch, capsys, pid, files, gen):
    import test_verifiability as tv
    return tv.run_verify(monkeypatch, capsys, pid, files, gen)


def test_positive_control_v2_project_verifies(decision_script, monkeypatch, capsys, test_rekor):
    pytest.importorskip("py_ecc")
    pid, files, gen = _project(decision_script)
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out


# ---------------------------------------------------------------- finding 1: round fixed in Seal-2, all stamps
def test_f1_extra_later_tsa_stamp_fails(decision_script, monkeypatch, capsys, test_rekor):
    """An operator who re-stamps Seal-2 later (to move an anchor) leaves a reply that is either unlisted
    (fails the file check) or, if listed, later than the round allows (fails timing)."""
    pytest.importorskip("py_ecc")
    import test_verifiability as tv
    pid, files, gen = _project(decision_script)
    files[f"projects/{pid}/seal-2.freetsa.tsr"] = b"seal-2|freetsa"
    gen["seal-2"]["freetsa"] = tv._iso(tv.T1 - 30)
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "differ from those commit.json lists" in out and "is not 60 s after" in out


def test_f1_unknown_proof_file_fails(decision_script, monkeypatch, capsys, test_rekor):
    pytest.importorskip("py_ecc")
    pid, files, gen = _project(decision_script)
    files[f"projects/{pid}/seal-2.othertsa.tsr"] = b"seal-2|digicert"
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "unexpected proof file seal-2.othertsa.tsr" in out


def test_f1_round_in_seal2_not_derived_from_anchor(decision_script):
    """The beacon record must use the round the COMMITTED Seal-2 names, whatever the stamps say."""
    import test_verifiability as tv
    from sealkit import beacon
    with pytest.raises(beacon.BeaconError, match="seal-2 names"):
        beacon.beacon_doc("p", {"beacon_round": tv.R1 - 1}, tv.SEAL2_C, tv.GEN, tv.REKOR_T, tv._fetched(tv.R1))


# ---------------------------------------------------------------- finding 2: Rekor single-shot Seal-2
def _replace_record(files, pid, stage, stmt, t, **kw):
    """Publish a different record for `stage` (and make the search index return it instead)."""
    import test_verifiability as tv
    path = f"projects/{pid}/{stage}.rekor.json"
    old = json.loads(files[path])["uuid"]
    uuid, e = tv.fake_rekor_entry(stmt, t, **kw)
    files[path] = json.dumps({"uuid": uuid, "entry": e, "statement": stmt.decode()}).encode()
    files["_uuids"] = [u for u in files["_uuids"] if u != old] + [uuid]


@pytest.mark.parametrize("attack", ["second_seal2_unpublished", "second_seal1_unpublished",
                                    "second_seal1_published", "seal2_record_withheld", "seal1_record_withheld",
                                    "entry_other_commitment", "forged_set", "signed_by_other_key",
                                    "seal1_logged_after_seal2", "seal2_logged_after_round", "index_omits_own_entry",
                                    "no_pinned_key"])
def test_r2_operator_key_single_shot(decision_script, monkeypatch, capsys, test_rekor, attack):
    """Seal-1 and Seal-2 are each logged exactly once under the pinned operator key, and nothing under that
    key before the round is unpublished: K private universes of a project cannot all stay hidden."""
    pytest.importorskip("py_ecc")
    import test_verifiability as tv
    from sealkit import rekor
    pid, files, gen = _project(decision_script, two_rekor=(attack == "second_seal2_unpublished"))
    s1stmt = json.loads(files[f"projects/{pid}/seal-1.rekor.json"])["statement"].encode()
    s2stmt = json.loads(files[f"projects/{pid}/seal-2.rekor.json"])["statement"].encode()
    if attack == "second_seal1_unpublished":  # a hidden alternative Seal-1 universe
        u, e = tv.fake_rekor_entry(tv.stmt_auto("seal-1", pid, "2" * 64), tv.REKOR_T1 - 50)
        files["_uuids"].append(u)
        files.setdefault("_orphans", {})[u] = e
    elif attack == "second_seal1_published":  # ... published: two Seal-1 for one project
        stmt = tv.stmt_auto("seal-1", pid, "2" * 64)
        u, e = tv.fake_rekor_entry(stmt, tv.REKOR_T1 - 50)
        files[f"projects/{pid}-alt/seal-1.rekor.json"] = json.dumps(
            {"uuid": u, "entry": e, "statement": stmt.decode()}).encode()
        files["_uuids"].append(u)
    elif attack in ("seal2_record_withheld", "seal1_record_withheld"):
        st = "seal-2" if attack.startswith("seal2") else "seal-1"
        rec = json.loads(files.pop(f"projects/{pid}/{st}.rekor.json"))
        files.setdefault("_orphans", {})[rec["uuid"]] = rec["entry"]
    elif attack == "entry_other_commitment":
        _replace_record(files, pid, "seal-2", tv.stmt_auto("seal-2", pid, "1" * 64, tv.R1), tv.REKOR_T)
    elif attack == "forged_set":  # entry "signed" by a log key that is not the pinned Rekor key
        o_priv, o_pub = rekor.new_keypair()
        _replace_record(files, pid, "seal-2", s2stmt, tv.REKOR_T, rekor_priv=o_priv, rekor_pub=o_pub)
    elif attack == "signed_by_other_key":  # a real log entry, but not by the operator key
        _replace_record(files, pid, "seal-2", s2stmt, tv.REKOR_T, priv=rekor.new_keypair()[0])
    elif attack == "seal1_logged_after_seal2":
        _replace_record(files, pid, "seal-1", s1stmt, tv.REKOR_T + 10)
    elif attack == "seal2_logged_after_round":
        _replace_record(files, pid, "seal-2", s2stmt, tv.T1 + 5)
    elif attack == "index_omits_own_entry":
        own = json.loads(files[f"projects/{pid}/seal-2.rekor.json"])["uuid"]
        files["_uuids"] = [u for u in files["_uuids"] if u != own]
    elif attack == "no_pinned_key":
        monkeypatch.setattr(rekor, "OPERATOR_KEYS", [])
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1, (attack, out)
    assert "VERIFIED -" not in out


def test_r2_orphan_after_round_is_only_a_note(decision_script, monkeypatch, capsys, test_rekor):
    pytest.importorskip("py_ecc")
    import test_verifiability as tv
    from sealkit import rekor
    pid, files, gen = _project(decision_script)
    u, e = tv.fake_rekor_entry(tv.stmt_auto("seal-1", "p-later", "3" * 64), tv.T1 + 3600)
    files["_uuids"].append(u)
    files.setdefault("_orphans", {})[u] = e
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out
    assert "NOTE 1 unpublished operator-key entry after this project's round" in out
    # negative control: the same kind of orphan BEFORE the round fails the project
    u2, e2 = tv.fake_rekor_entry(tv.stmt_auto("seal-1", "p-earlier", "4" * 64), tv.T1 - 7200)
    files["_uuids"].append(u2)
    files["_orphans"][u2] = e2
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "no unpublished statement under any pinned operator key before this project's round (1 found" in out


def test_r2_entries_after_round_do_not_count_for_exactly_one(decision_script, monkeypatch, capsys, test_rekor):
    """Second review #4: only entries integrated before the round count; a published Seal-2 duplicate after
    the round neither helps nor hurts."""
    pytest.importorskip("py_ecc")
    import test_verifiability as tv
    from sealkit import rekor
    pid, files, gen = _project(decision_script)
    stmt = tv.stmt_auto("seal-2", pid, "5" * 64, tv.R1)
    u, e = tv.fake_rekor_entry(stmt, tv.T1 + 600)
    files["_uuids"].append(u)
    _with_index_extra(files, pid, [(f"projects/{pid}/seal-2.rekor.json", {"uuid": u, "entry": e,
                                                                          "statement": stmt.decode()})])
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out


def _with_index_extra(files, pid, extra):
    """Freeze the ledger index as the published records plus `extra` [(record path, record)] files."""
    import test_verifiability as tv
    files["_index"] = tv.build_index(files, extra)
    files["_auto_index"] = False
    for p, r in extra:  # the fake Rekor index resolves signers from published records
        files.setdefault("_orphans", {})[r["uuid"]] = r["entry"]


def rotated_keys(vf="2027-01-01T00:00:00+00:00", logged_at=None, signer=None, new=None):
    """OP_KEYS plus a second key whose rotation statement is logged in (test) Rekor under `signer`."""
    from datetime import datetime
    import test_verifiability as tv
    from sealkit import rekor
    new_priv, new_pub = new or rekor.new_keypair()
    stmt = rekor.rotation_statement(rekor.key_sha256(new_pub), vf)
    t = int(datetime.fromisoformat(vf).timestamp()) - 86400 if logged_at is None else logged_at
    u, e = tv.fake_rekor_entry(stmt, t, priv=signer or tv.OP_PRIV)
    return tv.OP_KEYS + [{"public_key_pem": new_pub, "valid_from": vf,
                          "rotation_record": {"uuid": u, "entry": e, "statement": stmt.decode()}}], new_priv


def test_r3_rotation_must_be_logged_by_previous_key_before_valid_from(test_rekor):
    from datetime import datetime
    from sealkit import rekor
    good, _ = rotated_keys()
    assert rekor.operator_key_problems(good) == []
    assert rekor.current_key_at(datetime.fromisoformat("2026-06-01T00:00:00+00:00"), good) is good[0]
    assert rekor.current_key_at(datetime.fromisoformat("2027-06-01T00:00:00+00:00"), good) is good[1]
    vf = "2027-01-01T00:00:00+00:00"
    late, _ = rotated_keys(logged_at=int(datetime.fromisoformat(vf).timestamp()) + 5)
    assert "back-dated" in " ".join(rekor.operator_key_problems(late))  # negative control: back-dated rotation
    self_signed, _ = rotated_keys(signer=rekor.new_keypair()[0])
    assert rekor.operator_key_problems(self_signed)
    no_record = [dict(good[0]), {k: v for k, v in good[1].items() if k != "rotation_record"}]
    assert rekor.operator_key_problems(no_record)
    assert rekor.operator_key_problems([]) == ["no operator Rekor key is pinned (sealkit/rekor.py OPERATOR_KEYS)"]


def test_r2_core_refuses_unpinned_operator_key(tmp_path, monkeypatch):
    import test_verifiability as tv
    from sealkit import rekor
    f = tmp_path / "op.pem"
    f.write_text(tv.OP_PRIV)
    priv, pub = rekor.load_operator_key(str(f))
    assert rekor.key_sha256(pub) == rekor.key_sha256(tv.OP_PUB) and priv == tv.OP_PRIV
    g = tmp_path / "other.pem"
    g.write_text(rekor.new_keypair()[0])
    with pytest.raises(rekor.RekorError, match="not the current pinned"):
        rekor.load_operator_key(str(g))
    with pytest.raises(rekor.RekorError, match="not set"):
        rekor.load_operator_key("")
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", [])
    with pytest.raises(rekor.RekorError, match="no operator Rekor key is pinned"):
        rekor.load_operator_key(str(f))


def test_r2_core_refuses_to_start_without_operator_key(monkeypatch):
    from sealkit import beacon
    from studio import main
    import dataclasses
    from studio import config
    monkeypatch.setattr(main, "workflow_fingerprint", lambda: main.WORKFLOW_FINGERPRINT)
    monkeypatch.setattr(beacon, "bls_available", lambda: True)
    monkeypatch.setattr(config, "S", dataclasses.replace(config.S, operator_key_file=""))
    with pytest.raises(SystemExit, match="operator Rekor key unusable"):
        main.launch_dbos()


def test_r2_operator_key_tool_never_prints_private_key(tmp_path):
    import subprocess
    import sys as _s
    from sealkit import rekor
    tool = str(ROOT / "tools" / "operator-key.py")
    out = subprocess.run([_s.executable, tool, "new", str(tmp_path / "k.pem"), "--valid-from",
                          "2026-11-16T00:00:00+00:00"], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    priv = (tmp_path / "k.pem").read_text()
    assert "PRIVATE KEY" in priv and "PRIVATE KEY" not in out.stdout + out.stderr
    entry = json.loads(out.stdout[out.stdout.index("{"):])
    assert rekor.key_sha256(entry["public_key_pem"]) == rekor.key_sha256(rekor.public_of(priv))
    again = subprocess.run([_s.executable, tool, "new", str(tmp_path / "k.pem")], capture_output=True, text=True,
                           timeout=60)
    assert again.returncode != 0  # never overwrites an existing key


# ---------------------------------------------------------------- second review #2: required stages
def _rewrite_final(files, pid, mutate):
    from sealkit.commitment import commit
    p = f"projects/{pid}/reveal/seals/final.json"
    fin = json.loads(files[p])
    mutate(fin["doc"])
    c, salt = commit(fin["doc"])
    files[p] = json.dumps({"stage": "final", "commitment": c, "salt_hex": salt.hex(), "doc": fin["doc"]}).encode()
    files[f"projects/{pid}/final.commit.json"] = json.dumps(
        {"commitment": c, "proofs": {"digicert": {}, "sectigo": {}, "ots": {}}}).encode()


@pytest.mark.parametrize("version", [1, 2])
def test_r2_empty_commitments_final_is_never_verified(decision_script, monkeypatch, capsys, test_rekor, version):
    pytest.importorskip("py_ecc")
    pid, files, gen = _project(decision_script, version=version, pid=f"p-empty{version}")
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out  # positive control
    _rewrite_final(files, pid, lambda d: d.__setitem__("commitments", {}))
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "FAIL the final record commits to seal-1 (always required)" in out and "VERIFIED -" not in out


@pytest.mark.parametrize("drop", ["seal-2", "decision", "launch_log"])
def test_r2_verdict_from_results_needs_its_stages(decision_script, monkeypatch, capsys, test_rekor, drop):
    pytest.importorskip("py_ecc")
    pid, files, gen = _project(decision_script, version=1, pid="p-res")

    def mutate(d):
        d["verdict"] = "SUPPORTED"
        if drop != "launch_log":
            d["commitments"].pop(drop)
    _rewrite_final(files, pid, mutate)
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "VERIFIED -" not in out
    assert ("non-empty, revealed launch log" in out) if drop == "launch_log" else (f"commits to {drop}" in out)


# ---------------------------------------------------------------- second review #3: unbounded tolerance = 0
def test_r2_unbounded_tolerance_must_be_zero(decision_script):
    import test_verifiability as tv
    from sealkit import determinism
    from sealkit.schema import SealError, validate_seal1
    s1 = copy.deepcopy(tv._seal1(decision_script, 2))
    s1["predictions"][0] = {"id": "p1", "metric": "gap", "op": ">=", "threshold": 0}  # threshold 0, no mutation
    s1["replication_tolerance"] = {"gap": 0.0}
    validate_seal1(s1)
    assert determinism.tolerance_bound(s1, "gap") == float("inf")
    s1["replication_tolerance"] = {"gap": 1e-9}  # negative control: any non-zero tolerance is refused
    with pytest.raises(SealError, match="must be 0"):
        validate_seal1(s1)


# ---------------------------------------------------------------- second review #6: TSA name -> own root
def test_r2_tsa_reply_verifies_only_under_its_own_root():
    from sealkit import timestamps
    c = json.loads((DATA / "seal-1.commit.json").read_text())["commitment"]
    for name in ("digicert", "sectigo"):
        timestamps.rfc3161_verify((DATA / f"seal-1.{name}.tsr").read_bytes(), c, tsa=name)
    with pytest.raises(timestamps.TimestampError):  # negative control: DigiCert's reply passed off as Sectigo's
        timestamps.rfc3161_verify((DATA / "seal-1.digicert.tsr").read_bytes(), c, tsa="sectigo")
    with pytest.raises(timestamps.TimestampError):
        timestamps.rfc3161_verify((DATA / "seal-1.sectigo.tsr").read_bytes(), c, tsa="freetsa")
    with pytest.raises(timestamps.TimestampError, match="unknown TSA"):
        timestamps.rfc3161_verify((DATA / "seal-1.sectigo.tsr").read_bytes(), c, tsa="othertsa")


# ---------------------------------------------------------------- second review #7: cutover placeholder
def test_r2_v1_cutover_is_set_and_not_too_early():
    from datetime import datetime, timezone
    import test_verifiability as tv
    v = tv._verify_mod()
    cut = datetime.fromisoformat(v.V1_CUTOVER_UTC)
    assert cut.tzinfo is not None, "V1_CUTOVER_UTC needs a time zone"
    assert cut >= datetime(2026, 11, 16, 13, 0, tzinfo=timezone.utc), "set V1_CUTOVER_UTC to the wf-8 deploy time"


# ---------------------------------------------------------------- finding 3 (verify side): cutover + schema
def test_f3_v1_after_cutover_is_a_downgrade(decision_script, monkeypatch, capsys):
    import test_verifiability as tv
    pid, files, gen = _project(decision_script, version=1)
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out  # positive control: stamped before the cutover
    gen["seal-1"] = {"digicert": "2026-11-20T00:00:00+00:00", "sectigo": "2026-11-20T00:00:01+00:00"}
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "schema v1 (operator-drawn salt) allowed" in out
    assert tv  # noqa


def test_f3_verify_runs_validate_seal2(decision_script, monkeypatch, capsys, test_rekor):
    pytest.importorskip("py_ecc")
    from sealkit.commitment import commit
    pid, files, gen = _project(decision_script)
    p = f"projects/{pid}/reveal/seals/seal-2.json"
    rv = json.loads(files[p])
    rv["doc"].pop("determinism")  # a v2 Seal-2 without its determinism class
    c, salt = commit(rv["doc"])
    rv |= {"commitment": c, "salt_hex": salt.hex()}
    files[p] = json.dumps(rv).encode()
    files[f"projects/{pid}/seal-2.commit.json"] = json.dumps(
        {"commitment": c, "proofs": {"digicert": {}, "sectigo": {}, "ots": {}}}).encode()
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "seal schema v2" in out


# ---------------------------------------------------------------- finding 4: no silent relay fallback
def test_f4_core_requires_bls(monkeypatch):
    import test_verifiability as tv
    from sealkit import beacon
    monkeypatch.setattr(beacon, "bls_verify", lambda *a, **k: None)  # as if py_ecc were missing
    ok = tv._round(tv.R1)
    get = tv._fake_get({beacon.CLOUDFLARE: ok, "https://api.drand.sh": ok})
    with pytest.raises(beacon.BeaconError, match="py_ecc"):
        beacon.fetch_round(tv.R1, relays=(beacon.CLOUDFLARE, "https://api.drand.sh"), get=get)
    got = beacon.fetch_round(tv.R1, relays=(beacon.CLOUDFLARE, "https://api.drand.sh"), get=get, require_bls=False)
    assert got["bls_verified"] is False
    with pytest.raises(beacon.BeaconError):  # two drand.sh relays are not enough: cloudflare is required
        beacon.fetch_round(tv.R1, relays=("https://api.drand.sh", "https://api2.drand.sh"),
                           get=tv._fake_get({"https://api.drand.sh": ok, "https://api2.drand.sh": ok}),
                           require_bls=False)


def test_f4_core_refuses_to_start_without_py_ecc(monkeypatch):
    from sealkit import beacon
    from studio import main
    monkeypatch.setattr(beacon, "bls_available", lambda: False)
    monkeypatch.setattr(main, "workflow_fingerprint", lambda: main.WORKFLOW_FINGERPRINT)
    with pytest.raises(SystemExit, match="py_ecc"):
        main.launch_dbos()


def test_f4_verify_relay_fallback_is_a_note_not_ok(decision_script, monkeypatch, capsys, test_rekor):
    import test_verifiability as tv
    from sealkit import beacon
    pytest.importorskip("py_ecc")
    pid, files, gen = _project(decision_script)  # built while BLS works
    sig = tv._round(tv.R1)["signature"]
    monkeypatch.setattr(beacon, "bls_verify", lambda *a, **k: None)
    v = tv._verify_mod()
    monkeypatch.setattr(v, "relay_signatures", lambda r: {beacon.CLOUDFLARE: sig, "https://api.drand.sh": sig})
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert "  NOTE drand signature NOT cryptographically checked" in out
    assert "  OK   drand BLS signature" not in out and "  OK   drand signature" not in out
    monkeypatch.setattr(v, "relay_signatures", lambda r: {"https://api.drand.sh": sig, "https://api2.drand.sh": sig})
    rc, out = _verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 1 and "FAIL drand signature unconfirmed" in out


@pytest.fixture
def test_rekor(monkeypatch):
    import test_verifiability as tv
    from sealkit import rekor
    monkeypatch.setattr(rekor, "REKOR_PUBLIC_KEY_PEM", tv.TEST_REKOR_PUB)


@pytest.fixture(autouse=True)
def operator_keys(monkeypatch):
    import test_verifiability as tv
    from sealkit import rekor
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", tv.OP_KEYS)


# ---------------------------------------------------------------- finding 7: pinned TSA roots
def test_f7_tsa_roots_are_pinned_not_the_system_bundle(tmp_path, monkeypatch):
    from sealkit import timestamps
    assert timestamps.pinned_roots().endswith("tsa-roots.pem")
    c = json.loads((DATA / "seal-1.commit.json").read_text())["commitment"]
    tsr = (DATA / "seal-1.digicert.tsr").read_bytes()
    timestamps.rfc3161_verify(tsr, c)  # a v1-era reply still verifies under the pinned roots
    # negative control: a root file without the DigiCert root -> the same reply no longer verifies
    pem = (ROOT / "sealkit" / "tsa-roots.pem").read_text()
    blocks = [b for b in pem.split("-----END CERTIFICATE-----") if "BEGIN CERTIFICATE" in b]
    no_digicert = "".join(b + "-----END CERTIFICATE-----\n" for b in blocks[1:])
    (tmp_path / "roots.pem").write_text(no_digicert)
    with pytest.raises(timestamps.TimestampError):
        timestamps.rfc3161_verify(tsr, c, cafile=str(tmp_path / "roots.pem"))
    # a swapped root file is refused before anything is verified against it
    monkeypatch.setattr(timestamps, "TSA_ROOTS_PEM", str(tmp_path / "roots.pem"))
    with pytest.raises(timestamps.TimestampError, match="pinned"):
        timestamps.rfc3161_verify(tsr, c)


# ---------------------------------------------------------------- finding 3: strict schema_version
@pytest.mark.parametrize("bad", [0, -1, 3, 1.0, 2.0, True, False, "2", None])
def test_f3_schema_version_is_strict(decision_script, bad):
    from sealkit import beacon
    from sealkit.schema import SealError, schema_version, validate_seal1
    from test_verifiability import _seal1
    s1 = copy.deepcopy(_seal1(decision_script, 2))
    s1["schema_version"] = bad
    with pytest.raises(SealError, match="schema_version"):
        schema_version(s1)
    with pytest.raises(SealError):
        validate_seal1(s1)
    with pytest.raises(beacon.BeaconError):  # never silently read as v1 (downgrade)
        beacon.uses_beacon(s1)


def test_f3_schema_version_positive_controls(decision_script):
    from sealkit.schema import schema_version
    from test_verifiability import _seal1
    assert schema_version(_seal1(decision_script, 1)) == 1 and "schema_version" not in _seal1(decision_script, 1)
    assert schema_version(_seal1(decision_script, 2)) == 2


# ---------------------------------------------------------------- finding 5: determinism caps
def test_f5_gpu_projects_capped_at_tolerance(decision_script):
    from sealkit import determinism
    from sealkit.commitment import commit
    from sealkit.schema import SealError, validate_seal2
    from test_verifiability import _run, _seal1, _seal2
    s1 = copy.deepcopy(_seal1(decision_script, 2))
    s1["compute"] = {"kind": "gpu"}
    c1, _ = commit(s1)
    got = determinism.classify(_run(0.9), _run(0.9), s1["replication_tolerance"], ["acc"],
                               allow_exact=determinism.exact_allowed(s1))
    assert got["class"] == "tolerance" and not got["problems"]
    blk = {"class": "tolerance", "metrics_sha256": got["metrics_sha256"], "a": _run(0.9), "b": _run(0.9)}
    validate_seal2(_seal2(s1, c1, blk), s1, c1)
    with pytest.raises(SealError, match="class"):  # negative control: GPU may not seal "exact"
        validate_seal2(_seal2(s1, c1, dict(blk, **{"class": "exact"})), s1, c1)


def test_f5_tolerance_bounded_by_mutation_delta_and_threshold(decision_script):
    from sealkit import determinism
    from sealkit.schema import SealError, validate_seal1
    from test_verifiability import _seal1
    s1 = _seal1(decision_script, 2)  # acc: threshold 0.9 -> <= 0.045; mutation min_abs_delta 0.1 -> <= 0.05
    assert determinism.tolerance_bound(s1, "acc") == pytest.approx(0.045)
    for ok in (0.0, 0.045):
        validate_seal1(dict(s1, replication_tolerance={"acc": ok}))
    with pytest.raises(SealError, match="exceeds its bound"):  # negative control
        validate_seal1(dict(s1, replication_tolerance={"acc": 0.0451}))
    s2 = copy.deepcopy(s1)
    s2["controls"]["mutations"][0]["min_abs_delta"] = 0.02
    with pytest.raises(SealError, match="exceeds its bound"):
        validate_seal1(dict(s2, replication_tolerance={"acc": 0.02}))
    from studio.workflow import _validate_plan
    plan = json.loads((ROOT / "fixtures" / "nullbroken" / "plan.json").read_text())
    plan["replication_tolerance"] = {"accuracy": 0.5}
    with pytest.raises(ValueError, match="exceeds its bound"):
        _validate_plan(plan)


def test_f5_non_finite_decision_metrics_rejected(decision_script):
    from sealkit import determinism
    from sealkit.commitment import commit
    from sealkit.schema import SealError, validate_seal2
    from test_verifiability import _run, _seal1, _seal2
    for bad in (float("nan"), float("inf"), "0.9", None):
        got = determinism.classify(_run(bad), _run(bad), {"acc": 0.0}, ["acc"])
        assert got["problems"] and got["class"] is None, bad
        with pytest.raises(ValueError):
            determinism.metrics_sha256(_run(bad))
    s1 = _seal1(decision_script, 2)
    c1, _ = commit(s1)
    with pytest.raises(SealError):
        validate_seal2(_seal2(s1, c1, {"class": "exact", "metrics_sha256": None, "a": _run(float("nan")),
                                       "b": _run(float("nan"))}), s1, c1)


# ---------------------------------------------------------------- finding 8: resumed pre-wf-8 plans
def test_f8_resumed_plan_without_tolerance_is_sealed_strict_not_rejected():
    from studio.workflow import determinism_block, seal1_tolerance
    plan = json.loads((ROOT / "fixtures" / "nullbroken" / "plan.json").read_text())
    plan.pop("replication_tolerance")
    assert seal1_tolerance(plan) == {"accuracy": 0.0}
    a = {"seed": 1, "arm": "main", "metrics": {"accuracy": 0.7}}
    assert not determinism_block(a, dict(a), plan)["problems"]
    assert determinism_block(a, dict(a, metrics={"accuracy": 0.7000001}), plan)["problems"]  # strict, not lax
    plan["compute"] = {"kind": "gpu"}
    blk = determinism_block(a, dict(a), plan)
    assert blk["class"] == "tolerance" and not blk["problems"]


@pytest.fixture
def decision_script(tmp_path):
    p = tmp_path / "decision.py"
    p.write_text('import json\nprint(json.dumps({"verdict": "INCONCLUSIVE", "n_results": 0}))\n')
    return p
