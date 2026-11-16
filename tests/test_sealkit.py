"""Each rule is tested with the input that must be refused (positive controls), plus one happy path."""
import copy
import json
import os
from pathlib import Path

import pytest

from sealkit.canonical import canonical, sha256_file, sha256_hex
from sealkit.commitment import commit, verify_reveal
from sealkit.decide import run_decision
from sealkit.gate import check_launch
from sealkit.ledger import seal_to_ledger
from sealkit.schema import SealError, validate_seal1, validate_seal2

DECISION_SRC = '''import json, sys, pathlib
res = [json.loads(p.read_text()) for p in sorted(pathlib.Path(sys.argv[1]).glob("*/result.json"))]
attempts = json.load(open(sys.argv[2]))
recall = sum(r["recall"] for r in res) / len(res)
print(json.dumps({"verdict": "SUPPORTED" if recall >= 0.9 else "REFUTED", "n_results": len(res),
                  "mean_recall": recall, "n_attempts": len(attempts)}))
'''
TREE = "a" * 40
IMAGE = "ghcr.io/thebotclub/archlab-harness@sha256:" + "b" * 64


@pytest.fixture
def decision(tmp_path):
    p = tmp_path / "decision.py"
    p.write_text(DECISION_SRC)
    return p


@pytest.fixture
def seal1(decision):
    return validate_seal1({
        "kind": "seal-1", "project_id": "p-test", "family_id": "f-test", "claim": "X beats Y at recall",
        "predictions": [{"id": "p1", "metric": "mean_recall", "op": ">=", "threshold": 0.9}],
        "seeds": {"start": 1000000, "end": 1000010}, "arm_seeds": {"main": {"start": 1000000, "end": 1000010}},
        "min_valid_seeds": 8,
        "controls": {"trivial_control": {"expect": "recall<=0.05", "checks": [{"metric": "recall", "op": "<=", "threshold": 0.05}]},
                     "null_arm": {"expect": "recall~chance", "checks": [{"metric": "recall", "op": "<=", "threshold": 0.3}]},
                     "mutations": [{"name": "shuffle_targets", "metric": "recall", "min_abs_delta": 0.3}]},
        "decision": {"path": "decision.py", "sha256": sha256_file(decision)},
        "hidden_eval_salt_sha256": "c" * 64, "visibility": "private", "max_attempts_per_seed": 3,
    })


@pytest.fixture
def seal2(seal1):
    c1, _ = commit(seal1, salt=b"\x01" * 32)
    d = validate_seal2({
        "kind": "seal-2", "project_id": "p-test", "seal1_commitment": c1, "harness_tree": TREE,
        "image_digest": IMAGE, "harness_sha256": {"harness.tar.gz": "d" * 64},
        "control_outputs": {"trivial_control": {"recall": 0.01}, "null_arm": {"recall": 0.11}},
        "mutation_results": [{"name": "shuffle_targets", "baseline": 0.95, "mutated": 0.1}],
    }, seal1, c1)
    d["sealed_at"] = "2026-11-10T13:30:00+00:00"
    return d


# --- commitment (M8) ---
def test_canonical_is_key_order_independent():
    assert canonical({"b": 1, "a": [1, 2]}) == canonical({"a": [1, 2], "b": 1})


def test_commitment_roundtrip_and_tamper(seal1):
    c, salt = commit(seal1)
    assert verify_reveal(seal1, salt, c)
    t = copy.deepcopy(seal1)
    t["predictions"][0]["threshold"] = 0.8  # moving the goalposts after the fact
    assert not verify_reveal(t, salt, c)
    assert not verify_reveal(seal1, os.urandom(32), c)


def test_commitment_hides_content(seal1):
    c1, _ = commit(seal1)
    c2, _ = commit(seal1)
    assert c1 != c2  # fresh salt: identical seals are unlinkable, contents not guessable


# --- seal-1 schema (H6 controls must be declared) ---
@pytest.mark.parametrize("path", [("controls", "null_arm"), ("controls", "trivial_control"), ("decision",)])
def test_seal1_requires_controls_and_decision(seal1, path):
    d = copy.deepcopy(seal1)
    tgt = d
    for k in path[:-1]:
        tgt = tgt[k]
    del tgt[path[-1]]
    with pytest.raises(SealError):
        validate_seal1(d)


def test_seal1_rejects_empty_mutations(seal1):
    d = copy.deepcopy(seal1)
    d["controls"]["mutations"] = []
    with pytest.raises(SealError):
        validate_seal1(d)


# --- seal-2 (B2 chain + H6 mutation check) ---
def test_seal2_must_chain_to_seal1(seal1, seal2):
    d = {k: v for k, v in seal2.items() if k != "sealed_at"}
    with pytest.raises(SealError, match="chain"):
        validate_seal2(d, seal1, "e" * 64)


def test_seal2_refuses_insensitive_harness(seal1, seal2):
    d = {k: v for k, v in seal2.items() if k != "sealed_at"}
    d["mutation_results"] = [{"name": "shuffle_targets", "baseline": 0.95, "mutated": 0.93}]  # metric barely moved
    with pytest.raises(SealError, match="insensitive"):
        validate_seal2(d, seal1, d["seal1_commitment"])


def test_seal2_refuses_unpinned_image(seal1, seal2):
    d = {k: v for k, v in seal2.items() if k != "sealed_at"}
    d["image_digest"] = "ghcr.io/thebotclub/archlab-harness:latest"
    with pytest.raises(SealError):
        validate_seal2(d, seal1, d["seal1_commitment"])


# --- broker gate (B2 + H4) ---
def _m(seed=1000000, attempt=1, **kw):
    return {"harness_tree": TREE, "image_digest": IMAGE, "seed": seed, "attempt": attempt, **kw}


def test_gate_happy(seal1, seal2):
    check_launch(_m(), seal1, seal2, [])


@pytest.mark.parametrize("bad", [
    {"harness_tree": "f" * 40}, {"image_digest": IMAGE.replace("b" * 64, "0" * 64)},
    {"seed": 999}, {"seed": 1000010},
])
def test_gate_refuses_unsealed_job(seal1, seal2, bad):
    with pytest.raises(SealError):
        check_launch(_m(**bad), seal1, seal2, [])


def test_gate_refuses_without_seal2(seal1, seal2):
    with pytest.raises(SealError, match="not sealed"):
        check_launch(_m(), seal1, None, [])
    s = dict(seal2)
    s.pop("sealed_at")
    with pytest.raises(SealError, match="not sealed"):
        check_launch(_m(), seal1, s, [])


def test_gate_refuses_rerun_until_pass(seal1, seal2):
    done = [{"seed": 1000000, "attempt": 1, "outcome": "ok", "infra_evidence": None}]
    with pytest.raises(SealError, match="rerun-until-pass"):
        check_launch(_m(attempt=2), seal1, seal2, done)
    # preempted without evidence is treated the same
    no_ev = [{"seed": 1000000, "attempt": 1, "outcome": "preempted", "infra_evidence": None}]
    with pytest.raises(SealError):
        check_launch(_m(attempt=2), seal1, seal2, no_ev)


def test_gate_allows_rerun_after_evidenced_preemption(seal1, seal2):
    pre = [{"seed": 1000000, "attempt": 1, "outcome": "preempted", "infra_evidence": {"notice": "spot reclaim"}}]
    check_launch(_m(attempt=2), seal1, seal2, pre)
    with pytest.raises(SealError, match="next in sequence"):
        check_launch(_m(attempt=3), seal1, seal2, pre)


def test_gate_caps_attempts(seal1, seal2):
    ev = {"notice": "x"}
    hist = [{"seed": 1000000, "attempt": i, "outcome": "preempted", "infra_evidence": ev} for i in (1, 2, 3)]
    with pytest.raises(SealError, match="max_attempts"):
        check_launch(_m(attempt=4), seal1, seal2, hist)


# --- decision runner (H3) ---
def _results(tmp_path, recalls, tree=TREE):
    rd = tmp_path / "results"
    for i, r in enumerate(recalls):
        (rd / str(1000000 + i)).mkdir(parents=True)
        (rd / str(1000000 + i) / "result.json").write_text(json.dumps(
            {"recall": r, "harness_tree": tree, "image_digest": IMAGE, "seed": 1000000 + i, "arm": "main"}))
    return rd


def test_decide_supported_and_refuted(tmp_path, decision, seal1, seal2):
    out = run_decision(decision, seal1, seal2, _results(tmp_path, [0.95, 0.93]), [])
    assert out["verdict"] == "SUPPORTED" and out["runner"]["n_result_files"] == 2
    out = run_decision(decision, seal1, seal2, _results(tmp_path / "b", [0.5, 0.6]), [])
    assert out["verdict"] == "REFUTED"  # planted-false control: a false claim comes back REFUTED


def test_decide_refuses_edited_script(tmp_path, decision, seal1, seal2):
    decision.write_text(DECISION_SRC.replace(">= 0.9", ">= 0.5"))  # loosen the bar after seeing data
    with pytest.raises(SealError, match="hash mismatch"):
        run_decision(decision, seal1, seal2, _results(tmp_path, [0.6]), [])


def test_decide_refuses_foreign_results(tmp_path, decision, seal1, seal2):
    with pytest.raises(SealError, match="sealed build"):
        run_decision(decision, seal1, seal2, _results(tmp_path, [0.95], tree="9" * 40), [])


def test_decide_refuses_miscounted_results(tmp_path, seal1, seal2):
    bad = tmp_path / "bad.py"
    bad.write_text('import json; print(json.dumps({"verdict": "SUPPORTED", "n_results": 1}))')
    s1 = copy.deepcopy(seal1)
    s1["decision"]["sha256"] = sha256_file(bad)
    with pytest.raises(SealError, match="n_results"):
        run_decision(bad, s1, seal2, _results(tmp_path, [0.95, 0.2, 0.1]), [])  # drops "crashed" seeds


# --- ledger write (offline) ---
def test_ledger_write_is_immutable_and_salt_free(tmp_path, seal1):
    out = seal_to_ledger(tmp_path, "p-test", "seal-1", seal1, stamp=False)
    rec = json.loads((tmp_path / "projects/p-test/seal-1.commit.json").read_text())
    assert rec["commitment"] == out["record"]["commitment"]
    assert out["salt_hex"] not in (tmp_path / "projects/p-test/seal-1.commit.json").read_text()
    assert verify_reveal(seal1, bytes.fromhex(out["salt_hex"]), rec["commitment"])
    with pytest.raises(FileExistsError):
        seal_to_ledger(tmp_path, "p-test", "seal-1", seal1, stamp=False)


# --- review 2026-11-11 (H5/M7/C1/L5) ---
def test_seal1_null_claim_needs_positive_control(seal1):
    d = copy.deepcopy(seal1)
    d["predictions"] = [{"id": "p1", "metric": "recall", "aggregate": "count_ge", "criterion": 0.8, "op": "==", "threshold": 0}]
    with pytest.raises(SealError, match="positive control"):
        validate_seal1(d)
    d["controls"]["positive_control"] = {"metric": "recall", "aggregate": "mean", "op": ">=", "threshold": 0.9, "n_seeds": 2}
    d["arm_seeds"] = {"main": {"start": 1000000, "end": 1000008}, "positive_control": {"start": 1000008, "end": 1000010}}
    d["min_valid_seeds"] = 6
    validate_seal1(d)


@pytest.mark.parametrize("agg,op", [("max", ">="), ("min", "<=")])
def test_seal1_refuses_weak_aggregates(seal1, agg, op):
    d = copy.deepcopy(seal1)
    d["predictions"][0].update(aggregate=agg, op=op)
    with pytest.raises(SealError):
        validate_seal1(d)


def test_seal1_min_valid_floor(seal1):
    d = copy.deepcopy(seal1)
    d["min_valid_seeds"] = 1
    with pytest.raises(SealError, match="min_valid"):
        validate_seal1(d)


def test_seal2_refuses_failed_control_check(seal1, seal2):
    d = {k: v for k, v in seal2.items() if k != "sealed_at"}
    d["control_outputs"] = {"trivial_control": {"recall": 0.5}, "null_arm": {"recall": 0.11}}  # majority predictor at 0.5?
    with pytest.raises(SealError, match="control checks"):
        validate_seal2(d, seal1, d["seal1_commitment"])


def test_decide_refuses_result_not_matching_launch_log(tmp_path, decision, seal1, seal2):
    rd = _results(tmp_path, [0.95, 0.93])
    with pytest.raises(SealError, match="launch log"):
        run_decision(decision, seal1, seal2, rd, [], expected_sha={"1000000": "0" * 64, "1000001": "1" * 64})


def test_decide_refuses_wrong_arm(tmp_path, decision, seal1, seal2):
    rd = _results(tmp_path, [0.95])
    f = rd / "1000000" / "result.json"
    f.write_text(f.read_text().replace('"arm": "main"', '"arm": "positive_control"'))
    with pytest.raises(SealError, match="sealed to arm"):
        run_decision(decision, seal1, seal2, rd, [])


def test_tsa_signature_verification_offline():
    """L5 + finding 7: real TSA replies from the ledger verify against the PINNED roots; a tampered digest fails."""
    from sealkit.timestamps import TimestampError, rfc3161_verify
    d = Path(__file__).parent / "data"
    c = json.loads((d / "seal-1.commit.json").read_text())["commitment"]
    for t in ("digicert", "sectigo"):
        tsr = (d / f"seal-1.{t}.tsr").read_bytes()
        rfc3161_verify(tsr, c)
        with pytest.raises(TimestampError):
            rfc3161_verify(tsr, "0" * 64)


# --- live third-party timestamps (network) ---
@pytest.mark.network
def test_live_rfc3161_and_ots(tmp_path, seal1):
    from sealkit.timestamps import rfc3161_inspect
    out = seal_to_ledger(tmp_path, "p-live", "seal-1", seal1, stamp=True)
    d = tmp_path / "projects/p-live"
    tsrs = sorted(d.glob("*.tsr"))
    assert len(tsrs) == 2
    for t in tsrs:
        info = rfc3161_inspect(t.read_bytes())
        assert info["status"] == "Granted" and info["digest"] == out["record"]["commitment"]
    assert (d / "seal-1.ots").stat().st_size > 100
    assert sha256_hex(b"") != out["record"]["commitment"]
