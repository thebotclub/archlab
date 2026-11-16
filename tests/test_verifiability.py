"""Verifiability phase C: beacon-derived eval salt, schema versioning, Rekor single-shot Seal-2, determinism
class, runtime determinism, replica-ready ledger. Offline: drand and Rekor answers come from tests/data
(real responses recorded from the public services); entries the tests need to sign themselves use a test
Rekor key."""
import base64
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sealkit import beacon, determinism, rekor
from sealkit.canonical import canonical, sha256_file
from sealkit.commitment import commit
from sealkit.schema import SealError, validate_seal1, validate_seal2

ROOT = Path(__file__).resolve().parent.parent
DRAND = json.loads((ROOT / "tests" / "data" / "drand-default-rounds.json").read_text())
REKOR_REAL = json.loads((ROOT / "tests" / "data" / "rekor-entry.json").read_text())
R1 = 5000000
T1 = beacon.round_time(R1)
SEAL2_C = hashlib.sha256(b"archlab seal-2 test vector").hexdigest()
OP_PRIV, OP_PUB = rekor.new_keypair()          # stands in for the pinned operator key
OP_KEYS = [{"public_key_pem": OP_PUB, "valid_from": "2020-01-01T00:00:00+00:00"}]
TEST_REKOR_PRIV, TEST_REKOR_PUB = rekor.new_keypair()  # stands in for Rekor's own key in synthetic entries


def _bls():
    pytest.importorskip("py_ecc", reason="py_ecc not installed")


def _round(r: int, relay: str = "https://api.drand.sh") -> dict:
    return DRAND["rounds"][str(r)][relay]


def _fake_get(answers: dict):
    """relay -> round json (or an Exception to raise)."""
    def get(url, timeout):
        for relay, ans in answers.items():
            if url.startswith(relay + "/"):
                if isinstance(ans, Exception):
                    raise ans
                assert f"/{beacon.CHAIN_HASH}/public/" in url
                return copy.deepcopy(ans)
        raise OSError("unreachable")
    return get


def _iso(t: int) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat()


GEN = {"digicert": _iso(T1 - 300), "sectigo": _iso(T1 - 297)}  # seal-2 stamped 5 min before round R1
REKOR_T = T1 - 240                                               # and logged in Rekor 4 min before it
REKOR_T1 = T1 - 3600                                             # Seal-1 logged an hour before the round


def _fetched(rnd: int = R1) -> dict:
    b = _round(rnd)
    return {"chain_hash": beacon.CHAIN_HASH, "round": rnd, "round_time_utc": _iso(beacon.round_time(rnd)),
            "signature": b["signature"], "previous_signature": b["previous_signature"],
            "randomness": b["randomness"], "bls_verified": True,
            "relays_agreeing": [beacon.CLOUDFLARE, "https://api.drand.sh"], "relays_rejected": {}}


def _sign(priv_pem: str, msg: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    return serialization.load_pem_private_key(priv_pem.encode(), None).sign(msg, ec.ECDSA(hashes.SHA256()))


def fake_rekor_entry(stmt: bytes, integrated_time: int, priv: str = OP_PRIV, rekor_priv: str = TEST_REKOR_PRIV,
                     rekor_pub: str = TEST_REKOR_PUB) -> tuple[str, dict]:
    """A Rekor entry exactly as the log would return it (single-leaf tree), signed by a TEST log key."""
    body = json.dumps(rekor.proposed_entry(stmt, priv)).encode()
    leaf = hashlib.sha256(b"\x00" + body).digest()
    e = {"body": base64.b64encode(body).decode(), "integratedTime": integrated_time, "logID": rekor.log_id(rekor_pub),
         "logIndex": 7}
    payload = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
    note = f"rekor.test - 1\n1\n{base64.b64encode(leaf).decode()}\n"
    sig_line = "— rekor.test " + base64.b64encode(b"\0\0\0\0" + _sign(rekor_priv, note.encode())).decode()
    e["verification"] = {"signedEntryTimestamp": base64.b64encode(_sign(rekor_priv, payload)).decode(),
                         "inclusionProof": {"logIndex": 0, "treeSize": 1, "rootHash": leaf.hex(), "hashes": [],
                                            "checkpoint": note + "\n" + sig_line + "\n"}}
    return "ab" * 8 + leaf.hex(), e


@pytest.fixture(autouse=True)
def operator_keys(monkeypatch):
    monkeypatch.setattr(rekor, "OPERATOR_KEYS", OP_KEYS)


@pytest.fixture
def test_rekor(monkeypatch):
    monkeypatch.setattr(rekor, "REKOR_PUBLIC_KEY_PEM", TEST_REKOR_PUB)


# ---------------------------------------------------------------- pinned chain + known vectors
def test_pinned_chain_equals_recorded_relay_info():
    for relay, info in DRAND["info"].items():
        assert info["hash"] == beacon.CHAIN_HASH, relay
        assert info["public_key"] == beacon.PUBLIC_KEY
        assert info["genesis_time"] == beacon.GENESIS_TIME and info["period"] == beacon.PERIOD
        assert info["schemeID"] == beacon.SCHEME_ID


@pytest.mark.parametrize("rnd", [5000000, 6646649])
def test_recorded_rounds_randomness_and_bls(rnd):
    _bls()
    sigs = {b["signature"] for b in DRAND["rounds"][str(rnd)].values()}
    assert len(sigs) == 1  # two independent relays served the same round
    b = _round(rnd)
    assert beacon.randomness(b["signature"]) == b["randomness"]
    assert beacon.bls_verify(rnd, b["signature"], b["previous_signature"]) is True
    assert beacon.bls_verify(rnd + 1, b["signature"], b["previous_signature"]) is False  # wrong round
    other = _round(5000000 if rnd != 5000000 else 6646649)
    assert beacon.bls_verify(rnd, other["signature"], b["previous_signature"]) is False  # wrong signature


def test_salt_derivation_known_vector():
    rnd = _round(R1)["randomness"]
    assert beacon.derive_salt(SEAL2_C, rnd) == 4323845732651894894
    h = hashlib.sha256(bytes.fromhex(SEAL2_C) + bytes.fromhex(rnd)).digest()
    assert beacon.derive_salt(SEAL2_C, rnd) == int.from_bytes(h[:8], "big") >> 2 < 2 ** 62
    assert beacon.derive_salt(SEAL2_C[::-1], rnd) != beacon.derive_salt(SEAL2_C, rnd)


def test_round_selection_rule():
    assert T1 == 1745431020  # genesis 1595431050 + (R1 - 1) * 30
    for t in range(T1 - 200, T1 + 200, 7):
        r = beacon.round_after(t)
        assert beacon.round_time(r) > t + beacon.DELAY_S >= beacon.round_time(r - 1)
        r2 = beacon.round_for_seal2(t)  # what a Seal-2 created at t names: delay + margin ahead
        assert beacon.round_time(r2) > t + beacon.DELAY_S + beacon.MARGIN_S >= beacon.round_time(r2 - 1)
    assert beacon.round_after(T1 - beacon.DELAY_S) == R1 + 1  # published exactly at t + delay is not "after"
    assert beacon.round_after(T1 - beacon.DELAY_S - 1) == R1
    assert not beacon.timing_problems(R1, GEN, REKOR_T)
    assert beacon.timing_problems(R1, {"digicert": _iso(T1 - 60)}, REKOR_T)  # stamped too close to the round
    assert beacon.timing_problems(R1, GEN, T1 - 59)                         # logged too close
    assert beacon.timing_problems(R1, GEN, None) and beacon.timing_problems(R1, {}, REKOR_T)
    with pytest.raises(beacon.BeaconError):
        beacon.anchor_time({"x": "2025-04-23T17:55:59"})  # no time zone: refused, never guessed


# ---------------------------------------------------------------- fetching (offline)
def test_fetch_round_bls_verified_from_recorded_relays():
    _bls()
    ok = _round(R1)
    bad = dict(ok, signature=_round(6646649)["signature"], randomness=_round(6646649)["randomness"])
    got = beacon.fetch_round(R1, relays=("https://a", "https://b", "https://c"),
                             get=_fake_get({"https://a": ok, "https://b": bad, "https://c": OSError("down")}))
    assert got["round"] == R1 and got["signature"] == ok["signature"] and got["randomness"] == ok["randomness"]
    assert got["bls_verified"] is True and got["relays_agreeing"] == ["https://a"]
    assert "BLS" in got["relays_rejected"]["https://b"] and "https://c" in got["relays_rejected"]


def test_fetch_round_refuses_bad_answers():
    ok = _round(R1)
    with pytest.raises(beacon.BeaconError):  # nothing reachable (round not published yet)
        beacon.fetch_round(R1, relays=("https://a",), get=_fake_get({}))
    with pytest.raises(beacon.BeaconError):
        beacon.fetch_round(R1, relays=("https://a",), get=_fake_get({"https://a": dict(ok, round=R1 + 1)}))
    with pytest.raises(beacon.BeaconError):
        beacon.fetch_round(R1, relays=("https://a",), get=_fake_get({"https://a": dict(ok, randomness="00" * 32)}))


# ---------------------------------------------------------------- seal-1 / seal-2 schema versions
@pytest.fixture
def decision_script(tmp_path):
    p = tmp_path / "decision.py"
    p.write_text('import json\nprint(json.dumps({"verdict": "INCONCLUSIVE", "n_results": 0}))\n')
    return p


def _seal1(decision_script, version=2, pid="p-v"):
    d = {"kind": "seal-1", "project_id": pid, "family_id": "f-v", "claim": "c",
         "predictions": [{"id": "p1", "metric": "acc", "op": ">=", "threshold": 0.9}],
         "seeds": {"start": 100, "end": 104}, "arm_seeds": {"main": {"start": 100, "end": 104}},
         "min_valid_seeds": 3,
         "controls": {"trivial_control": {"expect": "x", "checks": [{"metric": "acc", "op": "<=", "threshold": 0.6}]},
                      "null_arm": {"expect": "x", "checks": [{"metric": "acc", "op": "<=", "threshold": 0.6}]},
                      "mutations": [{"name": "shuffle_targets", "metric": "acc", "min_abs_delta": 0.1}]},
         "decision": {"path": "decision.py", "sha256": sha256_file(decision_script)},
         "visibility": "public", "max_attempts_per_seed": 2, "compute": {"kind": "cpu"}}
    if version == 1:
        d["hidden_eval_salt_sha256"] = hashlib.sha256((1234).to_bytes(8, "big")).hexdigest()
    else:
        d |= {"schema_version": 2, "eval_salt_rule": beacon.salt_rule(), "replication_tolerance": {"acc": 0.001},
              "rekor_log": {"log": rekor.REKOR_URL, "operator_key_sha256": rekor.key_sha256(OP_PUB)}}
    return validate_seal1(d)


def _run(acc, seed=100, **extra):
    return {"seed": seed, "arm": "main", "metrics": {"acc": acc, "loss": 0.5}, **extra}


def _det(s1, a=None, b=None):
    a, b = a or _run(0.91), b or _run(0.91)
    got = determinism.classify(a, b, s1["replication_tolerance"], determinism.decision_metrics(s1),
                               allow_exact=determinism.exact_allowed(s1))
    return {"class": got["class"], "metrics_sha256": got["metrics_sha256"], "abs_diff": got["abs_diff"], "a": a, "b": b}


def _seal2(s1, c1, det=None, rnd=R1):
    d = {"kind": "seal-2", "project_id": s1["project_id"], "seal1_commitment": c1, "harness_tree": "a" * 40,
         "image_digest": "img@sha256:" + "b" * 64, "harness_sha256": {"harness.tar.gz": "d" * 64},
         "control_outputs": {"trivial_control": {"acc": 0.5}, "null_arm": {"acc": 0.5}},
         "mutation_results": [{"name": "shuffle_targets", "baseline": 0.95, "mutated": 0.5}]}
    if s1.get("schema_version") == 2:
        d |= {"schema_version": 2, "determinism": det, "beacon_round": rnd}
    return d


def test_v1_seal1_still_validates_and_v2_rules(decision_script):
    _seal1(decision_script, 1)  # old scheme unchanged
    s1 = _seal1(decision_script, 2)
    assert "hidden_eval_salt_sha256" not in s1
    for mutate, msg in [(lambda d: d.pop("replication_tolerance"), "replication_tolerance"),
                        (lambda d: d["replication_tolerance"].pop("acc"), "missing for decision metric 'acc'"),
                        (lambda d: d["replication_tolerance"].__setitem__("acc", -1), ">= 0"),
                        (lambda d: d.__setitem__("hidden_eval_salt_sha256", "c" * 64), "public beacon"),
                        (lambda d: d["eval_salt_rule"].__setitem__("delay_s", 0), "differs from the pinned rule"),
                        (lambda d: d.__setitem__("eval_salt_rule", {"rule": "made-up"}), "no known beacon rule"),
                        (lambda d: d.pop("rekor_log"), "rekor_log"),
                        (lambda d: d.pop("compute"), "compute.kind"),
                        (lambda d: d.__setitem__("schema_version", 3), "schema_version")]:
        bad = copy.deepcopy(s1)
        mutate(bad)
        with pytest.raises(SealError, match=msg):
            validate_seal1(bad)


def test_determinism_class_and_round_sealed_in_seal2(decision_script):
    s1 = _seal1(decision_script, 2)
    c1, _ = commit(s1)
    exact = _det(s1)
    assert exact["class"] == "exact"
    validate_seal2(_seal2(s1, c1, exact), s1, c1)
    tol = _det(s1, _run(0.91), _run(0.9105))
    assert tol["class"] == "tolerance"
    validate_seal2(_seal2(s1, c1, tol), s1, c1)
    with pytest.raises(SealError, match="class"):  # claiming exact for runs that differ
        validate_seal2(_seal2(s1, c1, dict(tol, **{"class": "exact"})), s1, c1)
    with pytest.raises(SealError, match="beyond its declared"):
        validate_seal2(_seal2(s1, c1, _det(s1, _run(0.91), _run(0.95))), s1, c1)
    with pytest.raises(SealError, match="determinism"):
        validate_seal2(_seal2(s1, c1, None), s1, c1)
    for bad_round in (None, 0, 1.0 * R1, str(R1)):  # review F1: the round must be IN the committed doc
        with pytest.raises(SealError, match="beacon_round"):
            validate_seal2(_seal2(s1, c1, exact, rnd=bad_round), s1, c1)
    s1v1 = _seal1(decision_script, 1)
    c1v1, _ = commit(s1v1)
    with pytest.raises(SealError, match="schema_version"):
        validate_seal2(_seal2(s1v1, c1v1) | {"schema_version": 2, "determinism": exact}, s1v1, c1v1)
    validate_seal2(_seal2(s1v1, c1v1), s1v1, c1v1)  # old scheme: no determinism block needed


def test_canonical_metrics_hash_excludes_runtime_fields():
    a = _run(0.91, runtime_s=12.5, extra={"note": "x"}, env={"python": "3.12.1"}, status="ok", attempt=1)
    b = _run(0.91, runtime_s=99.0, extra={"note": "y"}, env={"python": "3.12.9"}, status="ok", attempt=2)
    assert determinism.metrics_sha256(a) == determinism.metrics_sha256(b)
    assert determinism.canonical_metrics(a) == {"seed": 100, "arm": "main", "metrics": {"acc": 0.91, "loss": 0.5}}
    assert determinism.metrics_sha256(a) == hashlib.sha256(canonical(
        {"seed": 100, "arm": "main", "metrics": {"acc": 0.91, "loss": 0.5}})).hexdigest()
    assert determinism.metrics_sha256(a) != determinism.metrics_sha256(_run(0.91, seed=101))
    assert determinism.metrics_sha256(a) != determinism.metrics_sha256(_run(0.9100000000000001))
    with pytest.raises(ValueError):  # review F5: non-finite metrics are refused, never hashed
        determinism.metrics_sha256(_run(float("nan")))


def test_classify_exact_vs_tolerance():
    tol, req = {"acc": 0.01}, ["acc"]
    assert determinism.classify(_run(0.5), _run(0.5), tol, req) == {
        "class": "exact", "metrics_sha256": [determinism.metrics_sha256(_run(0.5))] * 2, "abs_diff": {}, "problems": []}
    got = determinism.classify(_run(0.5), _run(0.505), tol, req)
    assert got["class"] == "tolerance" and not got["problems"] and got["abs_diff"]["acc"] == pytest.approx(0.005)
    assert determinism.classify(_run(0.5), _run(0.52), tol, req)["problems"]
    assert determinism.classify(_run(0.5), _run(0.505), {}, req)["problems"]  # no declared tolerance
    side = determinism.classify({**_run(0.5), "metrics": {"acc": 0.5, "t": 1.0}},
                                {**_run(0.5), "metrics": {"acc": 0.5, "t": 2.0}}, {}, req)
    assert side["class"] == "tolerance" and not side["problems"]  # non-decision metric: recorded, not fatal
    assert determinism.classify(_run(0.5), {**_run(0.5), "metrics": {}}, tol, req)["problems"]


def test_plan_requires_replication_tolerance():
    from studio.workflow import _validate_plan, determinism_block
    plan = json.loads((ROOT / "fixtures" / "nullbroken" / "plan.json").read_text())
    good = _validate_plan(copy.deepcopy(plan))
    assert good["replication_tolerance"] == {"accuracy": 0.0}
    for tol in (None, {}, {"accuracy": -0.1}, {"accuracy": "0"}, {"accuracy": float("inf")}):
        bad = copy.deepcopy(plan)
        if tol is None:
            bad.pop("replication_tolerance")
        else:
            bad["replication_tolerance"] = tol
        with pytest.raises(ValueError, match="replication_tolerance"):
            _validate_plan(bad)
    a = {"seed": 7, "arm": "main", "metrics": {"accuracy": 0.7}, "runtime_s": 1.0, "env": {"python": "3.12"}}
    blk = determinism_block(a, dict(a, runtime_s=2.0), good)
    assert blk["class"] == "exact" and not blk["problems"] and blk["env"] == {"python": "3.12"}
    assert "runtime_s" not in blk["a"]
    assert determinism_block(a, dict(a, metrics={"accuracy": 0.71}), good)["problems"]


# ---------------------------------------------------------------- Rekor (real entry + synthetic ones)
def test_real_rekor_entry_verifies_offline_against_pinned_key():
    assert REKOR_REAL["public_key_pem"].strip() == rekor.REKOR_PUBLIC_KEY_PEM.strip()
    assert rekor.log_id() == rekor.REKOR_LOG_ID
    (uuid, e), = REKOR_REAL["entry"].items()
    assert rekor.verify_entry(uuid, e) == []
    # negative controls: any change to what the log signed breaks SET, inclusion or checkpoint
    assert rekor.verify_entry(uuid, dict(e, integratedTime=e["integratedTime"] - 1))
    ip = e["verification"]["inclusionProof"]
    bad_ip = dict(ip, hashes=[ip["hashes"][1], ip["hashes"][0]] + ip["hashes"][2:])
    assert rekor.verify_entry(uuid, dict(e, verification=dict(e["verification"], inclusionProof=bad_ip)))
    bad_cp = dict(ip, checkpoint=ip["checkpoint"].replace(ip["checkpoint"].split("\n")[1], "1", 1))
    assert rekor.verify_entry(uuid, dict(e, verification=dict(e["verification"], inclusionProof=bad_cp)))
    assert rekor.verify_entry(uuid, e, pub_pem=TEST_REKOR_PUB)  # another log's key


def test_rekor_statement_and_deterministic_signature(test_rekor):
    stmt = rekor.statement("seal-2", "p-v", SEAL2_C, R1, seq=1, prev="a" * 64)
    assert json.loads(stmt) == {"kind": "archlab-seal-2-v1", "project_id": "p-v", "seal2_commitment": SEAL2_C,
                                "beacon_round": R1, "seq": 1, "prev": "a" * 64}
    assert json.loads(rekor.statement("seal-1", "p-v", SEAL2_C, seq=0, prev=rekor.GENESIS_PREV)) == {
        "kind": "archlab-seal-1-v1", "project_id": "p-v", "seal1_commitment": SEAL2_C, "seq": 0,
        "prev": rekor.GENESIS_PREV}
    with pytest.raises(ValueError):
        rekor.statement("seal-1", "p-v", SEAL2_C, seq=-1, prev=rekor.GENESIS_PREV)
    assert rekor.proposed_entry(stmt, OP_PRIV) == rekor.proposed_entry(stmt, OP_PRIV)  # retry = same entry
    uuid, e = fake_rekor_entry(stmt, REKOR_T)
    assert rekor.verify_entry(uuid, e) == [] and rekor.statement_problems(e, stmt, OP_PUB) == []
    other = rekor.statement("seal-2", "p-v", SEAL2_C, R1 + 1, seq=1, prev="a" * 64)
    assert rekor.statement_problems(e, other, OP_PUB)  # another round
    assert rekor.statement_problems(e, stmt, rekor.new_keypair()[1])  # another key


def test_rekor_submit_converges_on_existing_entry():
    import urllib.error
    calls = []

    def http(method, path, body=None):
        calls.append((method, path))
        if method == "POST":
            raise urllib.error.HTTPError(rekor.REKOR_URL + path, 409, "Conflict",
                                         {"Location": "/api/v1/log/entries/abc123"}, None)
        return {"abc123": {"x": 1}}
    assert rekor.submit({"kind": "hashedrekord"}, http=http) == {"abc123": {"x": 1}}
    assert calls == [("POST", "/api/v1/log/entries"), ("GET", "/api/v1/log/entries/abc123")]


# ---------------------------------------------------------------- beacon record + verify.py
def _beacon_doc(s2=None, c2=SEAL2_C, gen=GEN, rekor_t=REKOR_T):
    return beacon.beacon_doc("p-v", s2 or {"beacon_round": R1}, c2, gen, rekor_t, _fetched(R1))


def test_beacon_doc_and_verify_record(decision_script):
    _bls()
    s1 = _seal1(decision_script, 2)
    doc = _beacon_doc()
    assert doc["drand"]["round"] == R1 and doc["eval_salt"] == 4323845732651894894
    chk = beacon.verify_record(doc, seal1=s1, seal2={"beacon_round": R1}, seal2_commitment=SEAL2_C, gen_times=GEN,
                               rekor_time=REKOR_T, revealed_salt=doc["eval_salt"])
    assert all(ok is True for ok, _ in chk) and len(chk) >= 9, chk
    with pytest.raises(beacon.BeaconError):  # a round other than the one Seal-2 names is refused at sealing
        _beacon_doc(s2={"beacon_round": R1 + 1})
    with pytest.raises(beacon.BeaconError):  # Seal-2 stamped too late for its own round
        _beacon_doc(gen={"digicert": _iso(T1 - 10)})


@pytest.mark.parametrize("tamper", ["salt", "revealed", "round", "stamped_late", "logged_late", "no_rekor", "seal2",
                                    "sig", "rule", "chain"])
def test_verify_record_catches_tampering(decision_script, tamper):
    _bls()
    s1 = _seal1(decision_script, 2)
    doc, gen, c2, s2, rk = _beacon_doc(), dict(GEN), SEAL2_C, {"beacon_round": R1}, REKOR_T
    revealed = doc["eval_salt"]
    if tamper == "salt":
        doc["eval_salt"] += 1
    elif tamper == "revealed":
        revealed += 1
    elif tamper == "round":  # a different (already known) round than the committed Seal-2 names
        doc["drand"] |= {k: _round(6646649)[k] for k in ("signature", "previous_signature", "randomness")}
        doc["drand"]["round"] = 6646649
    elif tamper == "stamped_late":  # an extra, later TSA stamp of Seal-2 exists
        gen["freetsa"] = _iso(T1 - 30)
    elif tamper == "logged_late":
        rk = T1 - 10
    elif tamper == "no_rekor":
        rk = None
    elif tamper == "seal2":
        c2 = hashlib.sha256(b"another seal-2").hexdigest()
    elif tamper == "sig":
        doc["drand"]["signature"] = _round(6646649)["signature"]
    elif tamper == "rule":
        doc["rule"] = dict(doc["rule"], delay_s=0)
    elif tamper == "chain":
        doc["drand"]["chain_hash"] = "0" * 64
    chk = beacon.verify_record(doc, seal1=s1, seal2=s2, seal2_commitment=c2, gen_times=gen, rekor_time=rk,
                               revealed_salt=revealed)
    assert not all(ok is True for ok, _ in chk), tamper


def _verify_mod():
    sys.path.insert(0, str(ROOT / "tools"))
    import verify
    return verify


V1_GEN = {"digicert": "2026-11-11T09:00:00+00:00", "sectigo": "2026-11-11T09:00:02+00:00"}


def test_verify_py_eval_salt_checks_by_schema_version(decision_script):
    _bls()
    v = _verify_mod()
    s1v1 = _seal1(decision_script, 1)
    assert all(ok for ok, _ in v.eval_salt_checks(s1v1, None, None, SEAL2_C, 1234, V1_GEN, {}, None))
    assert not all(ok for ok, _ in v.eval_salt_checks(s1v1, None, None, SEAL2_C, 1235, V1_GEN, {}, None))
    s1 = _seal1(decision_script, 2)
    s2 = {"beacon_round": R1}
    doc = _beacon_doc()
    good = v.eval_salt_checks(s1, s2, doc, SEAL2_C, doc["eval_salt"], {}, GEN, REKOR_T)
    assert good and all(ok is True for ok, _ in good), good
    assert not all(ok for ok, _ in v.eval_salt_checks(s1, s2, None, SEAL2_C, doc["eval_salt"], {}, GEN, REKOR_T))
    assert not all(ok for ok, _ in v.eval_salt_checks(s1, s2, doc, SEAL2_C, doc["eval_salt"] ^ 1, {}, GEN, REKOR_T))
    assert not all(ok for ok, _ in v.eval_salt_checks(s1, s2, doc, SEAL2_C, doc["eval_salt"], {}, GEN, None))


def _ledger(pid: str, s1: dict, script: bytes, gen: dict, salt: int = 1234, two_rekor=False) -> dict:
    """A minimal fully-revealed project (no runs) laid out like the public ledger (+ reveal/)."""
    files, commits = {}, {}

    def stage(name, doc):
        c, salt_b = commit(doc)
        commits[name] = c
        files[f"projects/{pid}/reveal/seals/{name}.json"] = json.dumps(
            {"stage": name, "commitment": c, "salt_hex": salt_b.hex(), "doc": doc}).encode()
        files[f"projects/{pid}/{name}.commit.json"] = json.dumps(
            {"commitment": c, "proofs": {"digicert": {}, "sectigo": {}, "ots": {}}}).encode()
        for tsa in ("digicert", "sectigo"):
            files[f"projects/{pid}/{name}.{tsa}.tsr"] = f"{name}|{tsa}".encode()
        files[f"projects/{pid}/{name}.ots"] = b"ots"
        return c

    v2 = s1.get("schema_version") == 2
    c1 = stage("seal-1", s1)
    s2 = _seal2(s1, c1, _det(s1) if v2 else None)
    c2 = stage("seal-2", s2)
    uuids = []
    if v2:
        orphans = files.setdefault("_orphans", {})
        prev = rekor.GENESIS_PREV
        for seq, (st, c, rnd, t) in enumerate((("seal-1", c1, None, REKOR_T1), ("seal-2", c2, R1, REKOR_T))):
            stmt = rekor.statement(st, pid, c, rnd, seq=seq, prev=prev)
            prev = rekor.statement_sha256(stmt)
            uuid, e = fake_rekor_entry(stmt, t)
            uuids.append(uuid)
            files[f"projects/{pid}/{st}.rekor.json"] = json.dumps({"uuid": uuid, "entry": e,
                                                                   "statement": stmt.decode()}).encode()
        if two_rekor:  # a second, unpublished Seal-2 under the operator key before the round
            u2, e2 = fake_rekor_entry(stmt_auto("seal-2", pid, "0" * 64, R1), REKOR_T)
            uuids.append(u2)
            orphans[u2] = e2
        bdoc = beacon.beacon_doc(pid, s2, c2, gen["seal-2"], REKOR_T, _fetched())
        salt = bdoc["eval_salt"]
        stage("beacon", bdoc)
    djson = json.dumps({"verdict": "INCONCLUSIVE", "n_results": 0}).encode()
    stage("decision", {"kind": "decision", "seal1_commitment": c1, "seal2_commitment": c2, "verdict": "INCONCLUSIVE",
                       "results": {}, "decision_json_sha256": hashlib.sha256(djson).hexdigest()})
    stage("final", {"kind": "final", "verdict": "INCONCLUSIVE", "commitments": dict(commits),
                    "launch_log": {"rows": 0, "row_hashes": []}})
    files[f"projects/{pid}/reveal/decision.py"] = script
    files[f"projects/{pid}/reveal/decision.json"] = djson
    files[f"projects/{pid}/reveal/eval-salt.json"] = json.dumps({"salt": salt}).encode()
    files["_uuids"] = uuids
    return files


def run_verify(monkeypatch, capsys, pid: str, files: dict, gen: dict) -> tuple[int, str]:
    v = _verify_mod()
    uuids = files["_uuids"]
    monkeypatch.setattr(v, "fetch", lambda repo, br, path: files.get(path))
    monkeypatch.setattr(v, "listdir", lambda repo, br, path: [
        {"name": p.rsplit("/", 1)[1], "type": "file"} for p in files
        if p.startswith(path + "/") and "/" not in p[len(path) + 1:]])
    monkeypatch.setattr(v, "rfc3161_verify", lambda tsr, c, tsa=None: None)
    monkeypatch.setattr(v, "rfc3161_inspect", lambda tsr: {"gen_time": gen[tsr.decode().split("|")[0]]
                                                            [tsr.decode().split("|")[1]]})
    monkeypatch.setattr(v, "ots_digest_ok", lambda ots, c: True)
    record = re.compile(r"^projects/[^/]+/seal-[12]\.rekor\.json$")
    if files.get("_auto_index", True):  # the core commits one index file with every published record
        files["_index"] = build_index(files)
    monkeypatch.setattr(v, "ledger_index_files", lambda repo, br: dict(files["_index"]))
    by_leaf = {json.loads(b)["uuid"][-64:]: json.loads(b)["entry"] for p, b in files.items() if record.match(p)}
    by_leaf.update({u[-64:]: e for u, e in files.get("_orphans", {}).items()})

    def search(key):  # Rekor's index: every uuid whose entry is signed by `key`
        sha = rekor.key_sha256(key)
        return [u for u in uuids if u[-64:] in by_leaf and rekor._signer_sha(by_leaf[u[-64:]]) == sha]
    monkeypatch.setattr(v, "rekor_search", search)
    monkeypatch.setattr(v, "rekor_get_many", lambda us: {u: files["_orphans"][u] for u in us
                                                         if u in files.get("_orphans", {})})
    monkeypatch.setattr(sys, "argv", ["verify.py", pid])
    rc = v.main()
    return rc, capsys.readouterr().out


RECORD = re.compile(r"^projects/[^/]+/seal-[12]\.rekor\.json$")


def build_index(files: dict, extra=()) -> dict:
    """The ledger's rekor-index/ files for every published record (+ extra [(record path, record)])."""
    recs = [(p, json.loads(b)) for p, b in sorted(files.items()) if RECORD.match(p)] + list(extra)
    return {rekor.index_path(rekor.statement_sha256(r["statement"].encode())): rekor.index_file(p, r) for p, r in recs}


_SEQ = iter(range(1000, 10 ** 6))


def stmt_auto(stage, pid, c, rnd=None, seq=None, prev=None):
    """A statement with a chain link beyond the test project's own (seq 0, 1), unless given."""
    return rekor.statement(stage, pid, c, rnd, seq=next(_SEQ) if seq is None else seq, prev=prev or rekor.GENESIS_PREV)


def _gen_all(seal2_gen=GEN, seal1_gen=None):
    g = {st: dict(seal2_gen) for st in ("seal-1", "seal-2", "beacon", "decision", "final")}
    if seal1_gen:
        g["seal-1"] = dict(seal1_gen)
    return g


@pytest.mark.parametrize("version", [1, 2])
def test_verify_main_end_to_end_old_and_new_scheme(decision_script, monkeypatch, capsys, test_rekor, version):
    """tools/verify.py on a whole revealed project: an old-scheme (v1, stamped before the cutover) project
    still VERIFIES, a v2 project verifies through Rekor + the beacon, and a v2 project whose beacon record
    is withheld FAILS closed."""
    _bls()
    pid = f"p-e2e-v{version}"
    gen = _gen_all(GEN, V1_GEN)
    s1 = _seal1(decision_script, version, pid)
    files = _ledger(pid, s1, decision_script.read_bytes(), gen)
    rc, out = run_verify(monkeypatch, capsys, pid, files, gen)
    assert rc == 0, out
    assert ("drand BLS signature verifies" in out) == (version == 2)
    assert ("exactly one seal-2 statement for this project before the round" in out) == (version == 2)
    assert ("matches Seal-1 (schema v1)" in out) == (version == 1)
    if version == 2:  # withhold the beacon: final no longer names it -> fail closed, not skipped
        fin = json.loads(files[f"projects/{pid}/reveal/seals/final.json"])
        fin["doc"]["commitments"].pop("beacon")
        fin["doc"]["mechanical_verdict"] = "INCONCLUSIVE"  # a verdict computed from results
        c, salt_b = commit(fin["doc"])
        files[f"projects/{pid}/reveal/seals/final.json"] = json.dumps(
            {"stage": "final", "commitment": c, "salt_hex": salt_b.hex(), "doc": fin["doc"]}).encode()
        files[f"projects/{pid}/final.commit.json"] = json.dumps(
            {"commitment": c, "proofs": {"digicert": {}, "sectigo": {}}}).encode()
        rc, out = run_verify(monkeypatch, capsys, pid, files, gen)
        assert rc == 1 and "the final record commits to the beacon (required: v2 verdict from results)" in out
        assert "beacon record (eval salt source) is committed and revealed" in out


# ---------------------------------------------------------------- runtime determinism (runner)
def _runner():
    sys.path.insert(0, str(ROOT / "runtime"))
    import runner
    return runner


def test_runner_determinism_env_and_hook(tmp_path):
    r = _runner()
    det, out = tmp_path / "det", tmp_path / "env.json"
    det.mkdir()
    (det / "sitecustomize.py").write_text(r.DETERMINISM_PY)
    env = r.determinism_env(1000003, det, out)
    assert env["PYTHONHASHSEED"] == "1000003" and env["CUBLAS_WORKSPACE_CONFIG"] == ":4096:8"
    assert {env[k] for k in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "ARCHLAB_THREADS")} == {"2"}
    p = subprocess.run([sys.executable, "-c", "import os; print(hash('archlab'), 'ARCHLAB_ENV_OUT' in os.environ)"],
                       env={**os.environ, **env}, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    info = json.loads(out.read_text())  # the hook ran in the harness process and recorded its settings
    assert info["threads"] == 2 and "error" not in info
    if "torch" in info:
        assert info["deterministic_algorithms"] in ("strict", "warn_only") and info["cudnn_benchmark"] is False
    assert p.stdout.split()[1] == "False"  # popped: children do not overwrite the record
    p2 = subprocess.run([sys.executable, "-c", "print(hash('archlab'))"], env={**os.environ, **env},
                        capture_output=True, text=True, timeout=120)
    assert p.stdout.split()[0] == p2.stdout.strip()  # PYTHONHASHSEED pins str hashing
    host = r.host_env()
    assert host["python"] and "numpy" in host and "torch" in host


# ---------------------------------------------------------------- ledger hooks + stages
def test_migration_009_is_additive_and_append_only():
    sql = (ROOT / "db" / "009_verifiability.sql").read_text()
    assert "'beacon'" in sql and "'replication'" in sql
    for st in ("'seal-1'", "'seal-2'", "'decision'", "'final'"):
        assert st in sql  # no existing stage dropped
    assert "CREATE TABLE IF NOT EXISTS studio.replica_log" in sql
    assert "BEFORE UPDATE OR DELETE ON studio.replica_log" in sql and "BEFORE TRUNCATE ON studio.replica_log" in sql
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON studio.replica_log, studio.operator_chain FROM archlab_app" in sql
    assert "GRANT SELECT, INSERT ON studio.replica_log, studio.operator_chain TO archlab_app" in sql
    assert "BEFORE UPDATE OR DELETE ON studio.operator_chain" in sql and "seq         bigint PRIMARY KEY" in sql
    assert "rekor_keys" not in sql and "private" not in sql.lower()  # the operator key is a k8s Secret, not DB
    assert "DROP TABLE" not in sql.upper().replace("DROP TRIGGER", "")
    s001 = (ROOT / "db" / "001_sealing.sql").read_text()  # launch-log uniqueness untouched
    assert "CREATE UNIQUE INDEX IF NOT EXISTS launch_log_one_launch ON studio.launch_log (project_id, seed, attempt) WHERE event = 'launch';" in s001
    assert "CREATE UNIQUE INDEX IF NOT EXISTS launch_log_one_outcome ON studio.launch_log (project_id, seed, attempt) WHERE event = 'outcome';" in s001


def test_beacon_is_a_sealed_stage_and_committed_by_final():
    from studio import integrity, workflow
    import inspect
    assert "beacon" in integrity.STAGES
    assert '"beacon"' in inspect.getsource(workflow.step_final_seal)
