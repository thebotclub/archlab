"""Offline tests for the studio's mechanical parts: tree hash (vs real git), generated decision script,
plan validation, attacker calibration matcher."""
import json
import subprocess
from pathlib import Path

import pytest

from sealkit.canonical import sha256_file
from sealkit.decide import run_decision
from studio import decision_template, gittree


def test_tree_hash_matches_git(tmp_path):
    files = {"run.py": b"print(1)\n", "README.md": b"# x\n", "lib/a.py": b"a=1\n", "lib/b/c.txt": b"c",
             "lib-x.py": b"dash sorts before slash\n"}
    for p, b in files.items():
        f = tmp_path / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b)
    run = lambda *a: subprocess.run(["git", "-c", "core.autocrlf=false", *a], cwd=tmp_path, check=True,
                                    capture_output=True, text=True).stdout.strip()
    run("init", "-q")
    run("add", "-A")
    assert gittree.tree_hash(files) == run("write-tree")


def test_tar_roundtrip_is_stable():
    files = {"b.py": b"2", "a/x.py": b"1"}
    t1, t2 = gittree.tar_files(files), gittree.tar_files(dict(reversed(list(files.items()))))
    assert t1 == t2 and gittree.files_from_tar(t1) == files


def _results(d: Path, recalls, tree="a" * 40, image="img@sha256:" + "b" * 64, status="ok"):
    for i, r in enumerate(recalls):
        (d / str(i)).mkdir(parents=True)
        (d / str(i) / "result.json").write_text(json.dumps(
            {"status": status, "metrics": {"recall": r}, "harness_tree": tree, "image_digest": image}))
    return d


@pytest.fixture
def seals(tmp_path):
    preds = decision_template.validate_predictions(
        [{"id": "p1", "metric": "recall", "aggregate": "count_ge", "criterion": 0.8, "op": "==", "threshold": 0}])
    script = tmp_path / "decision.py"
    script.write_bytes(decision_template.render(preds, 3))
    s1 = {"decision": {"sha256": sha256_file(script)}}
    s2 = {"harness_tree": "a" * 40, "image_digest": "img@sha256:" + "b" * 64}
    return script, s1, s2


def test_generated_decision_az_style(tmp_path, seals):
    script, s1, s2 = seals
    out = run_decision(script, s1, s2, _results(tmp_path / "r1", [0.12, 0.07, 0.11]), [])
    assert out["verdict"] == "SUPPORTED" and out["predictions"][0]["value"] == 0
    out = run_decision(script, s1, s2, _results(tmp_path / "r2", [0.12, 0.85, 0.11]), [])
    assert out["verdict"] == "REFUTED"  # one transition refutes the null


def test_generated_decision_inconclusive_when_too_few(tmp_path, seals):
    script, s1, s2 = seals
    out = run_decision(script, s1, s2, _results(tmp_path / "r", [0.1, 0.1]), [])
    assert out["verdict"] == "INCONCLUSIVE"


def test_generated_decision_counts_failed_runs(tmp_path, seals):
    script, s1, s2 = seals
    d = _results(tmp_path / "r", [0.1, 0.1, 0.1])
    _results(tmp_path / "r" / "x", [0.9], status="failed")  # nested dir is not a seed dir: ignored
    (tmp_path / "r" / "9").mkdir()
    (tmp_path / "r" / "9" / "result.json").write_text(json.dumps(
        {"status": "failed", "harness_tree": "a" * 40, "image_digest": "img@sha256:" + "b" * 64}))
    out = run_decision(script, s1, s2, d, [])
    assert out["n_results"] == 4 and out["n_valid"] == 3 and out["verdict"] == "SUPPORTED"


@pytest.mark.parametrize("bad", [
    {"id": "p", "metric": "m", "aggregate": "best_seed", "op": ">", "threshold": 1},
    {"id": "p", "metric": "m", "aggregate": "count_ge", "op": ">", "threshold": 1},
    {"id": "p", "metric": "m", "aggregate": "mean", "op": "~", "threshold": 1},
    {"id": "p", "metric": "m", "aggregate": "mean", "op": ">", "threshold": "high"},
])
def test_predictions_reject_unsealable(bad):
    with pytest.raises(ValueError):
        decision_template.validate_predictions([bad])


def test_generated_decision_mean_predictions_with_null_criterion(tmp_path):
    """Regression: criterion None (mean/median aggregates) must render as valid Python."""
    preds = decision_template.validate_predictions(
        [{"id": "p1", "metric": "recall", "aggregate": "mean", "op": ">=", "threshold": 0.99},
         {"id": "p2", "metric": "recall", "aggregate": "median", "op": "<=", "threshold": 1.0}])
    script = tmp_path / "decision.py"
    script.write_bytes(decision_template.render(preds, 3))
    s1 = {"decision": {"sha256": sha256_file(script)}}
    s2 = {"harness_tree": "a" * 40, "image_digest": "img@sha256:" + "b" * 64}
    out = run_decision(script, s1, s2, _results(tmp_path / "r", [0.9, 0.95, 0.92]), [])
    assert out["verdict"] == "REFUTED" and out["predictions"][0]["holds"] is False


# ---------------------------------------------------------------- 2026-11-11 architecture review
def _write_results(d: Path, rows):
    for seed, arm, recall in rows:
        (d / str(seed)).mkdir(parents=True)
        (d / str(seed) / "result.json").write_text(json.dumps(
            {"status": "ok", "seed": seed, "arm": arm, "metrics": {"recall": recall}, "harness_tree": "a" * 40,
             "image_digest": "img@sha256:" + "b" * 64}))
    return d


def _pc_seals(tmp_path, pc_threshold=0.95):
    preds = decision_template.validate_predictions(
        [{"id": "p1", "metric": "recall", "aggregate": "count_ge", "criterion": 0.8, "op": "==", "threshold": 0}])
    pc = decision_template.validate_positive_control(
        {"metric": "recall", "aggregate": "mean", "op": ">=", "threshold": pc_threshold, "n_seeds": 2})
    script = tmp_path / "decision.py"
    script.write_bytes(decision_template.render(preds, 3, pc))
    s1 = {"decision": {"sha256": sha256_file(script)}, "seeds": {"start": 1, "end": 6},
          "arm_seeds": {"main": {"start": 1, "end": 4}, "positive_control": {"start": 4, "end": 6}}}
    s2 = {"harness_tree": "a" * 40, "image_digest": "img@sha256:" + "b" * 64}
    return script, s1, s2


def test_h5_null_claim_with_broken_instrument_is_instrument_suspect(tmp_path):
    script, s1, s2 = _pc_seals(tmp_path)
    rd = _write_results(tmp_path / "r", [(1, "main", 0.1), (2, "main", 0.1), (3, "main", 0.1),
                                         (4, "positive_control", 0.7), (5, "positive_control", 0.72)])
    out = run_decision(script, s1, s2, rd, [])
    assert out["verdict"] == "INSTRUMENT_SUSPECT" and out["positive_control"]["holds"] is False


def test_h5_null_claim_with_working_instrument_is_supported(tmp_path):
    script, s1, s2 = _pc_seals(tmp_path)
    rd = _write_results(tmp_path / "r", [(1, "main", 0.1), (2, "main", 0.1), (3, "main", 0.1),
                                         (4, "positive_control", 0.97), (5, "positive_control", 0.99)])
    assert run_decision(script, s1, s2, rd, [])["verdict"] == "SUPPORTED"


def test_h3_threshold_leak_detected_and_fixture_plans_valid():
    from studio.workflow import _validate_plan, threshold_leaks
    root = Path(__file__).resolve().parent.parent / "fixtures"
    for name in ("leaky", "nullbroken"):
        _validate_plan(json.loads((root / name / "plan.json").read_text()))
    plan = json.loads((root / "nullbroken" / "plan.json").read_text())
    plan["harness_spec"] = "Train logistic regression; it should stay below 0.9 accuracy. " * 5
    assert threshold_leaks(plan)
    with pytest.raises(ValueError, match="equal to predicted thresholds"):
        _validate_plan(plan)
    plan["harness_spec"] = "Train logistic regression; it should stay below 90% accuracy. " * 5
    assert threshold_leaks(plan)


def test_h3_builder_spec_has_no_predictions_or_expectations():
    from studio.workflow import _builder_spec
    root = Path(__file__).resolve().parent.parent / "fixtures"
    spec = json.dumps(_builder_spec(json.loads((root / "nullbroken" / "plan.json").read_text())))
    for banned in ("predictions", "threshold", "expect", "summary", "min_abs_delta"):
        assert banned not in spec


def test_h5_null_plan_without_positive_control_rejected():
    from studio.workflow import _validate_plan
    root = Path(__file__).resolve().parent.parent / "fixtures"
    plan = json.loads((root / "nullbroken" / "plan.json").read_text())
    plan["controls"]["positive_control"] = None
    with pytest.raises(ValueError, match="positive_control"):
        _validate_plan(plan)


def test_l4_job_names_distinguish_projects_with_same_suffix():
    from studio.compute import cpu_job_name
    a = cpu_job_name("p20261111-aaaaaa", "run", 1000001, 1)
    b = cpu_job_name("p20261112-aaaaaa", "run", 1000001, 1)
    assert a != b and len(a) <= 63


def test_h2_image_match_compares_digests():
    from studio.compute import image_matches
    sealed = "europe-docker.pkg.dev/x/archlab-runtime@sha256:" + "a" * 64
    assert image_matches("europe-docker.pkg.dev/x/archlab-runtime@sha256:" + "a" * 64, sealed)
    assert image_matches("sha256:" + "a" * 64, sealed)
    assert not image_matches("ghcr.io/other@sha256:" + "b" * 64, sealed)
    assert not image_matches(None, sealed)


def test_h2_settle_cpu_flags_image_switch(monkeypatch):
    from studio import compute, k8s
    spec = {"_result_key": "k", "image_digest": "img@sha256:" + "a" * 64}
    monkeypatch.setattr(compute, "read_result_bytes", lambda s: json.dumps({"status": "ok"}).encode())
    monkeypatch.setattr(k8s, "job_status", lambda n: {"state": "succeeded", "reason": None})
    monkeypatch.setattr(k8s, "job_image_id", lambda n: "img@sha256:" + "f" * 64)
    out = compute.settle_cpu("j", spec)
    assert out["outcome"] == "provider_error" and "image_mismatch" in out["evidence"]


def test_l3_deadline_is_a_result_not_an_infra_failure(monkeypatch):
    from studio import compute, k8s
    spec = {"_result_key": "k", "image_digest": "img@sha256:" + "a" * 64}
    monkeypatch.setattr(compute, "read_result_bytes", lambda s: None)
    monkeypatch.setattr(k8s, "job_status", lambda n: {"state": "failed", "reason": "DeadlineExceeded"})
    monkeypatch.setattr(k8s, "job_image_id", lambda n: None)
    out = compute.settle_cpu("j", spec)
    assert out["outcome"] == "failed" and out["evidence"] is None


def test_l3_stopped_vm_without_evidence_is_failed(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from studio import compute, db
    lease = {"id": 1, "instance_id": "i-1", "created_at": datetime.now(timezone.utc) - timedelta(hours=1), "timeout_s": 7200}
    monkeypatch.setattr(db, "q1", lambda *a: lease)
    monkeypatch.setattr(compute, "read_result_bytes", lambda s: None)
    monkeypatch.setattr(compute, "ibm_status", lambda i: {"status": "stopped", "reasons": []})
    monkeypatch.setattr(compute, "_boot_log", lambda s: "start apt ok")
    monkeypatch.setattr(compute, "finish_lease", lambda *a: None)
    out = compute.settle_gpu(1, {"_result_key": "k", "_boot_log_key": "b", "image_digest": "i@sha256:" + "a" * 64, "timeout_s": 7200})
    assert out["outcome"] == "failed"
    monkeypatch.setattr(compute, "_boot_log", lambda s: "NVIDIA_DRIVER_NOT_LOADED")
    out = compute.settle_gpu(1, {"_result_key": "k", "_boot_log_key": "b", "image_digest": "i@sha256:" + "a" * 64, "timeout_s": 7200})
    assert out["outcome"] == "provider_error" and out["evidence"]["boot_log_markers"]


def test_m12_reservation_covers_the_vm_wall():
    from studio.compute import gpu_reservation
    from studio.config import S
    assert gpu_reservation(7200) >= (2 + 1) * S.ibm_rate_usd_h  # timeout + 1 h VM wall at least


def test_m4_workflow_fingerprint_is_acknowledged():
    """Changing project_workflow or the set of steps must be acknowledged in studio/main.py (RUNBOOK)."""
    from studio.main import WORKFLOW_FINGERPRINT, workflow_fingerprint
    assert workflow_fingerprint() == WORKFLOW_FINGERPRINT, (
        f"workflow fingerprint is now {workflow_fingerprint()}: bump WORKFLOW_VERSION and set WORKFLOW_FINGERPRINT")


def test_m4_fingerprint_covers_control_flow_helpers():
    """archlab-wf-7: helpers that decide the workflow's control flow are fingerprinted too."""
    from studio.main import CONTROL_FLOW_HELPERS, WORKFLOW_VERSION, workflow_fingerprint
    src = (Path(__file__).resolve().parent.parent / "studio" / "workflow.py").read_text(encoding="utf-8")
    assert WORKFLOW_VERSION == "archlab-wf-8"
    assert {"blocking_findings", "design_feedback", "merge_ledger", "loop_decision"} <= set(CONTROL_FLOW_HELPERS)
    changed = src.replace("if nonimp >= 2:", "if nonimp >= 3:", 1)
    assert changed != src and workflow_fingerprint(changed) != workflow_fingerprint(src)
    with pytest.raises(RuntimeError, match="merge_ledger"):
        workflow_fingerprint(src.replace("def merge_ledger(", "def merge_ledger_renamed(", 1))


def test_scout_never_reports_novel_on_an_empty_search(monkeypatch):
    """A failed/empty literature search must read as UNCHECKED, never as NOVEL (zero findings need proof)."""
    from studio import roles
    monkeypatch.setattr(roles, "arxiv_search", lambda t: [])
    monkeypatch.setattr(roles, "openalex_search", lambda t: [])
    out = roles.scout("p", {"claim": "x", "search_terms": ["x"]})
    assert out["overlap"] == "UNCHECKED" and out["n_papers_searched"] == 0


# ---------------------------------------------------------------- second review (2026-11-11)
def test_r2_leak_filter_normalises_numerals():
    from studio.workflow import threshold_leaks
    plan = {"predictions": [{"id": "p1", "metric": "acc", "aggregate": "mean", "op": "<", "threshold": 0.9}],
            "n_seeds": 6, "arms": [], "metrics": {}, "mutations": [], "compute": {"kind": "cpu"}, "controls": {}}
    for leak in ("0.90", ".9", "0.900", "90.0%", "ninety percent", "ninety per cent"):
        plan["harness_spec"] = f"train until accuracy {leak}"
        assert threshold_leaks(plan), leak
    plan["harness_spec"] = "train for 90 epochs with dropout 0.85"
    assert not threshold_leaks(plan)


def test_r2_positive_control_must_test_the_predicted_regime():
    from studio.workflow import positive_control_problems
    null = [{"id": "p1", "metric": "recall", "aggregate": "count_ge", "criterion": 0.8, "op": "==", "threshold": 0}]
    ok = {"metric": "recall", "aggregate": "count_ge", "criterion": 0.8, "op": ">=", "threshold": 2, "n_seeds": 3}
    assert positive_control_problems(null, ok) == []
    assert positive_control_problems(null, {**ok, "threshold": 1})          # one lucky seed of three
    assert positive_control_problems(null, {**ok, "metric": "loss"})        # different metric
    assert positive_control_problems(null, {**ok, "criterion": 0.5})        # easier bar than the prediction
    mean_null = [{"id": "p1", "metric": "acc", "aggregate": "mean", "op": "<", "threshold": 0.9}]
    assert positive_control_problems(mean_null, {"metric": "acc", "aggregate": "mean", "op": ">=", "threshold": 0.95, "n_seeds": 2}) == []
    assert positive_control_problems(mean_null, {"metric": "acc", "aggregate": "mean", "op": ">=", "threshold": 0.7, "n_seeds": 2})


def test_r2_count_floor_for_positive_claims():
    from studio.workflow import _validate_plan
    root = Path(__file__).resolve().parent.parent / "fixtures"
    plan = json.loads((root / "leaky" / "plan.json").read_text())
    plan["predictions"] = [{"id": "p1", "metric": "accuracy", "aggregate": "count_ge", "criterion": 0.9, "op": ">=", "threshold": 1}]
    with pytest.raises(ValueError, match="decided by luck"):
        _validate_plan(plan)


def test_r2_seal_survives_a_crash_between_proofs(monkeypatch):
    """M8: a failure after the TSA replies but before the OTS proof must not wedge the seal on retry."""
    from studio import db, integrity, ledger_push, objstore
    from sealkit import timestamps
    seals, arts, pushes, calls = {}, {}, {}, {"tsa": 0, "push": 0}
    def q1(sql, *a):
        if "FROM studio.seals" in sql and "seal_pushes" not in sql:
            return seals.get((a[0], a[1]))
        if "FROM studio.seal_pushes" in sql:
            return {"x": 1} if (a[0], a[1]) in pushes else None
        if "JOIN studio.seal_pushes" in sql:
            r = seals.get((a[0], a[1]))
            return r and {**r, "pushed_at": __import__("datetime").datetime(2026, 11, 11), "ledger_commit": "c" * 40}
        return None
    def q(sql, *a):
        if sql.strip().startswith("INSERT INTO studio.seals("):
            seals.setdefault((a[0], a[1]), {"commitment": a[2], "salt_hex": a[3], "doc": json.loads(a[4]), "record": json.loads(a[5])})
        elif "seal_pushes" in sql:
            pushes[(a[0], a[1])] = a[2]
        return []
    monkeypatch.setattr(db, "q1", q1); monkeypatch.setattr(db, "q", q); monkeypatch.setattr(db, "event", lambda *a, **k: None)
    def save(pid, name, data, ct=None):
        if name in arts and arts[name] != data:
            raise RuntimeError("immutable")
        arts[name] = data
        return {"sha256": "x", "key": name}
    monkeypatch.setattr(objstore, "save_artefact", save)
    monkeypatch.setattr(objstore, "load_artefact", lambda pid, name: arts.get(name))
    def stamp(c, need=2, tsas=None, timeout=20):
        calls["tsa"] += 1
        return {n: f"tsr-{n}-{calls['tsa']}".encode() for n, _ in (tsas or timestamps.TSAS)[:need]}
    monkeypatch.setattr(timestamps, "rfc3161_stamp", stamp)
    monkeypatch.setattr(timestamps, "rfc3161_inspect", lambda t: {"gen_time": "2026-11-11T00:00:00+00:00"})
    boom = {"n": 1}
    def ots(c):
        if boom["n"]:
            boom["n"] -= 1
            raise OSError("calendar down")
        return b"ots"
    monkeypatch.setattr(timestamps, "ots_stamp", ots)
    monkeypatch.setattr(ledger_push, "commit_files", lambda files, msg: calls.__setitem__("push", calls["push"] + 1) or "c" * 40)
    with pytest.raises(OSError):
        integrity.seal("p1", "seal-1", {"kind": "seal-1", "x": 1})
    out = integrity.seal("p1", "seal-1", {"kind": "seal-1", "x": 1})  # retry: must converge
    assert out["_commitment"] == seals[("p1", "seal-1")]["commitment"]
    assert calls["tsa"] == 1 and calls["push"] == 1  # TSA replies reused, not re-stamped


def test_r2_verify_fails_closed_without_a_reveal(monkeypatch, capsys):
    import sys as _s
    _s.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import verify
    monkeypatch.setattr(verify, "fetch", lambda *a: None)
    monkeypatch.setattr(_s, "argv", ["verify.py", "p-nonexistent"])
    assert verify.main() == 1
    assert "VERIFIED" not in capsys.readouterr().out.replace("VERIFICATION FAILED", "")


# ---------------------------------------------------------------- design review loop (2026-11-15)
def test_blocking_findings_on_review_and_ledger():
    from studio.workflow import blocking_findings, merge_ledger, _round_name
    rv = {"overall": "unsound", "findings": [
        {"severity": "critical", "title": "tiny task vectors", "explanation": "init already passes"},
        {"severity": "major", "title": "no failing control", "explanation": "x"},
        {"severity": "minor", "title": "coarse seeds", "explanation": "y"}, "junk"]}
    assert [f["title"] for f in blocking_findings(rv)] == ["tiny task vectors", "no failing control"]
    ledger = merge_ledger([], rv, 1)
    assert [f["id"] for f in blocking_findings(ledger)] == ["F1", "F2"]
    ledger[0]["status"] = "fixed"
    assert [f["id"] for f in blocking_findings(ledger)] == ["F2"]  # only OPEN ledger items block
    assert blocking_findings({"overall": "sound", "findings": []}) == []
    assert _round_name("plan.json", 3) == "design/plan-r3.json"
    assert _round_name("decision.py", 1) == "design/decision-r1.py"


def test_finalize_design_copies_round_once(monkeypatch):
    from studio import workflow
    store = {"p/design/plan-r2.json": b"P2", "p/design/plan-review-r2.json": b"R2", "p/design/decision-r2.py": b"D2",
             "p/plan.json": b"KEEP"}
    monkeypatch.setattr(workflow.objstore, "load_artefact", lambda pid, n: store.get(f"{pid}/{n}"))
    monkeypatch.setattr(workflow.objstore, "save_artefact", lambda pid, n, b, ct=None: store.__setitem__(f"{pid}/{n}", b))
    fn = getattr(workflow.step_finalize_design, "__wrapped__", workflow.step_finalize_design)
    fn("p", 2)  # step wrapper -> _finalize_design
    assert store["p/plan.json"] == b"KEEP" and store["p/plan-review.json"] == b"R2" and store["p/decision.py"] == b"D2"


def test_leak_message_shows_where_the_number_is():
    from studio.workflow import threshold_leaks
    plan = {"predictions": [{"id": "P1", "metric": "acc", "aggregate": "mean", "op": ">=", "threshold": 0.1}],
            "n_seeds": 5, "arms": [], "metrics": {}, "mutations": [], "compute": {"kind": "cpu"}, "controls": {},
            "harness_spec": "sweep lambda over the grid 0.1, 0.2 and pick the best on validation"}
    (hit,) = threshold_leaks(plan)
    assert "0.1" in hit and "lambda over the grid" in hit


def test_design_validation_feedback_accumulates(monkeypatch):
    """A retry must be told every earlier validation error, so fixing one cannot silently undo another."""
    from studio import workflow
    seen, errs = [], iter(["leak in harness_spec", "missing positive control", "leak in harness_spec"])
    monkeypatch.setattr(workflow, "_replayed", lambda *a: None)
    monkeypatch.setattr(workflow, "_stage", lambda *a, **k: None)
    monkeypatch.setattr(workflow.db, "project", lambda pid: {"mode": "normal"})
    monkeypatch.setattr(workflow.db, "event", lambda *a, **k: None)
    monkeypatch.setattr(workflow.attachments, "context", lambda *a: "")
    monkeypatch.setattr(workflow.roles, "design", lambda pid, fr, sc, extra, fb: seen.append(fb) or {})

    def bad(plan):
        raise ValueError(next(errs, "still bad"))
    monkeypatch.setattr(workflow, "_validate_plan", bad)
    fn = getattr(workflow.step_design, "__wrapped__", workflow.step_design)
    with pytest.raises(workflow.Stop):
        fn("p", {}, {}, 1, "")
    assert len(seen) == workflow.DESIGN_VALIDATION_ATTEMPTS
    assert "leak in harness_spec" in seen[2] and "missing positive control" in seen[2]
    assert seen[3].count("leak in harness_spec") == 1  # de-duplicated


# ---------------------------------------------------------------- offline data + review retry (2026-11-16)
def test_plan_review_retries_then_gate_flags_missing_review(monkeypatch):
    from studio import workflow
    calls, events, saved = [], [], {}
    monkeypatch.setattr(workflow, "_replayed", lambda *a: None)
    monkeypatch.setattr(workflow, "_art_json", lambda pid, n, o: saved.__setitem__(n, o))
    monkeypatch.setattr(workflow.db, "event", lambda pid, kind, msg, **k: events.append(msg))

    def flaky(pid, plan, prior=None):
        calls.append(1)
        if len(calls) < 3:
            raise RuntimeError("empty reply")
        return {"overall": "sound", "findings": []}
    monkeypatch.setattr(workflow.roles, "plan_review", flaky)
    fn = getattr(workflow.step_plan_review, "__wrapped__", workflow.step_plan_review)
    assert fn("p", {}, 2)["overall"] == "sound" and len(calls) == 3
    calls.clear()
    monkeypatch.setattr(workflow.roles, "plan_review", lambda pid, plan, prior=None: calls.append(1) or (_ for _ in ()).throw(RuntimeError("x")))
    assert fn("p", {}, 3)["overall"] == "unavailable" and len(calls) == workflow.PLAN_REVIEW_ATTEMPTS

    monkeypatch.setattr(workflow.db, "set_project", lambda *a, **k: None)
    monkeypatch.setattr(workflow.db, "project", lambda pid: {"title": "t"})
    pages = []
    monkeypatch.setattr(workflow.alerts, "send", lambda text, key=None, every_h=6.0: pages.append(key) or True)
    gate = getattr(workflow.step_gate_open, "__wrapped__", workflow.step_gate_open)
    plan = {"compute": {"kind": "cpu"}, "estimate": {"gpu_usd": 0, "gpu_usd_max": 0}}
    gate("p", plan, 0, True)
    assert "NO independent plan review" in events[-1]
    gate("p", plan, 0, False)
    assert "NO independent plan review" not in events[-1]


def test_offline_datasets_are_pinned_and_documented():
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("fetch_data", Path("runtime/fetch_data.py"))
    fd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fd)
    assert set(fd.SHA256) == {(n, f) for n in fd.SOURCES for f in fd.FILES}
    assert all(len(h) == 64 for h in fd.SHA256.values())
    contract = Path("runtime/CONTRACT.md").read_text(encoding="utf-8")
    from studio import roles
    for name in fd.SOURCES:
        assert name in contract and name in roles.DESIGN_SYS
    assert "COPY --from=data /opt/archlab/data" in Path("runtime/Dockerfile").read_text(encoding="utf-8")


def test_gpu_plan_cannot_use_offline_datasets():
    from studio.workflow import _validate_plan
    plan = json.loads((Path(__file__).resolve().parent.parent / "fixtures" / "leaky" / "plan.json").read_text())
    plan["harness_spec"] += " Load MNIST from /opt/archlab/data/mnist."
    _validate_plan(json.loads(json.dumps(plan)))  # cpu: fine
    plan["compute"]["kind"] = "gpu"
    with pytest.raises(ValueError, match="only on cpu"):
        _validate_plan(json.loads(json.dumps(plan)))
    from studio.workflow import OFFLINE_DATA_RE
    import re as _re
    for hit in ("Fashion-MNIST", "kmnist", "fashion_mnist", "MNIST-like digits", "/opt/archlab/data/x"):
        assert _re.search(OFFLINE_DATA_RE, hit, _re.I), hit
    for miss in ("mnistlike", "synthetic gaussian blobs"):
        assert not _re.search(OFFLINE_DATA_RE, miss, _re.I), miss


def test_fetch_data_refuses_wrong_bytes(monkeypatch, tmp_path):
    import importlib.util
    import io
    spec = importlib.util.spec_from_file_location("fetch_data", Path("runtime/fetch_data.py"))
    fd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fd)
    monkeypatch.setattr(fd.urllib.request, "urlopen", lambda url, timeout=0: io.BytesIO(b"tampered"))
    with pytest.raises(SystemExit, match="!= pinned"):
        fd.main(str(tmp_path))


# ---------------------------------------------------------------- model-failure recovery (2026-11-16)
@pytest.fixture
def mstep(monkeypatch):
    from studio import workflow
    log = []
    monkeypatch.setattr(workflow.DBOS, "sleep", lambda s: log.append(("sleep", s)))
    monkeypatch.setattr(workflow, "step_model_wait", lambda pid, st, err, w, n: log.append(("wait", w, n)))
    monkeypatch.setattr(workflow, "step_park", lambda pid, st, err: log.append(("park", st)))
    monkeypatch.setattr(workflow, "step_unpark", lambda pid, st, msg: log.append(("unpark", msg["actor"])))

    def flaky(n_fail, value="ok"):
        calls = []

        def fn(*a):
            calls.append(a)
            if len(calls) <= n_fail:
                raise workflow.llm.ModelUnavailable("gateway down")
            return value
        return fn, calls
    return workflow, log, flaky


def test_model_step_backs_off_then_succeeds(mstep):
    wf, log, flaky = mstep
    fn, calls = flaky(1)
    assert wf._model_step("p", "FRAME", fn, "p") == "ok"
    assert log == [("wait", wf.MODEL_RETRY_WAITS[0], 1), ("sleep", wf.MODEL_RETRY_WAITS[0])] and len(calls) == 2


def test_model_step_gives_up_without_park(mstep):
    wf, log, flaky = mstep
    fn, calls = flaky(99)
    with pytest.raises(wf._ModelGaveUp):
        wf._model_step("p", "DESIGN", fn, park=False)
    assert len(calls) == len(wf.MODEL_RETRY_WAITS) + 1 and not any(x[0] == "park" for x in log)


def test_model_step_parks_then_resumes(mstep, monkeypatch):
    wf, log, flaky = mstep
    fn, calls = flaky(len(wf.MODEL_RETRY_WAITS) + 1)
    msgs = iter([None, {"actor": "user:owner"}])
    monkeypatch.setattr(wf.DBOS, "recv", lambda topic, timeout_seconds: next(msgs))
    assert wf._model_step("p", "SCOUT", fn) == "ok"
    assert ("park", "SCOUT") in log and ("unpark", "user:owner") in log


def test_model_step_park_expires_to_stop(mstep, monkeypatch):
    wf, log, flaky = mstep
    fn, _ = flaky(99)
    monkeypatch.setattr(wf.DBOS, "recv", lambda topic, timeout_seconds: None)
    with pytest.raises(wf.Stop, match="not resumed"):
        wf._model_step("p", "ATTACK", fn)


def test_report_falls_back_to_plain(monkeypatch):
    from studio import workflow
    calls = []

    def rep(pid, verdict, reason="", plain=False):
        calls.append(plain)
        if not plain:
            raise workflow.llm.ModelUnavailable("down")
        return {"verdict": verdict}
    monkeypatch.setattr(workflow, "step_report", rep)
    monkeypatch.setattr(workflow.DBOS, "sleep", lambda s: None)
    monkeypatch.setattr(workflow, "step_model_wait", lambda *a: None)
    assert workflow._report("p", "REFUTED") == "REFUTED" and calls[-1] is True


def test_plain_report_has_the_sealed_facts():
    from studio.workflow import _plain_report
    t = _plain_report({"project": {"id": "p1", "title": "T"}, "qualifier": "CONTESTED", "ledger": "L",
                       "plan.json": {"summary": "S", "predictions": [{"id": "P1", "metric": "acc", "aggregate": "mean",
                                                                      "op": ">=", "threshold": 0.9}]},
                       "decision.json": {"verdict": "REFUTED"},
                       "seals": [{"stage": "seal-1", "commitment": "abc", "ledger_commit": "c1"}]}, "REFUTED", "")
    assert "**Verdict: REFUTED** (CONTESTED)" in t and "acc mean >= 0.9" in t and "seal-1: `abc`" in t


def test_report_budget_refusal_falls_back_to_plain(monkeypatch):
    from studio import workflow
    calls = []

    def rep(pid, verdict, reason="", plain=False):
        calls.append(plain)
        if not plain:
            raise workflow.llm.BudgetExceeded("project model budget reached")
        return {"verdict": verdict}
    monkeypatch.setattr(workflow, "step_report", rep)
    assert workflow._report("p", "SUPPORTED") == "SUPPORTED" and calls == [False, True]


def test_attack_park_expiry_gives_up_instead_of_stop(mstep, monkeypatch):
    wf, log, flaky = mstep
    fn, _ = flaky(99)
    monkeypatch.setattr(wf.DBOS, "recv", lambda topic, timeout_seconds: None)
    with pytest.raises(wf._ModelGaveUp):
        wf._model_step("p", "ATTACK", fn, give_up_on_expiry=True)


def test_attack_unreviewed_keeps_decision_verdict(monkeypatch):
    from studio import workflow
    saved = {}
    monkeypatch.setattr(workflow, "_replayed", lambda *a: None)
    monkeypatch.setattr(workflow, "_art_json", lambda pid, n, o: saved.__setitem__(n, o))
    monkeypatch.setattr(workflow.db, "event", lambda *a, **k: None)
    fn = getattr(workflow.step_attack_unreviewed, "__wrapped__", workflow.step_attack_unreviewed)
    out = fn("p", {"verdict": "REFUTED"}, "gateway down")
    assert out["verdict_after"] == "REFUTED" and out["qualifier"] == "CONTESTED" and "attack-summary.json" in saved
# ---------------------------------------------------------------- alert noise (2026-11-16)
def test_gate_open_pages_once_per_round(monkeypatch):
    from studio import workflow
    pages = []
    monkeypatch.setattr(workflow.db, "set_project", lambda *a, **k: None)
    monkeypatch.setattr(workflow.db, "event", lambda *a, **k: None)
    monkeypatch.setattr(workflow.db, "project", lambda pid: {"title": "t"})
    monkeypatch.setattr(workflow.alerts, "send", lambda text, key=None, every_h=6.0: pages.append((key, every_h)))
    gate = getattr(workflow.step_gate_open, "__wrapped__", workflow.step_gate_open)
    gate("p9", {"compute": {"kind": "cpu"}, "estimate": {"gpu_usd": 0, "gpu_usd_max": 0}, "design_round": 3}, 2)
    assert pages == [("gate-open:p9:3:1", 24 * 30)]


class _AlertDB:
    """Just enough of studio.db for maintenance.health_step: canned rows per SQL fragment."""
    def __init__(self, rows):
        self.rows, self.strikes = rows, {}

    def q(self, sql, *a):
        if "UPDATE studio.alerts SET count = 0" in sql:
            self.strikes[a[0]] = 0
            return []
        for k, v in self.rows.items():
            if k in sql:
                return v
        return []

    def q1(self, sql, *a):
        if "INSERT INTO studio.alerts" in sql and "strike" in sql:
            self.strikes[a[0]] = self.strikes.get(a[0], 0) + 1
            return {"count": self.strikes[a[0]]}
        r = self.q(sql, *a)
        return r[0] if r else None


def _health(monkeypatch, rows, fail_k8s=False):
    from studio import maintenance
    fake = _AlertDB(rows)
    sent = []
    monkeypatch.setattr(maintenance, "db", type("D", (), {"q": staticmethod(fake.q), "q1": staticmethod(fake.q1),
                                                         "month_spend": staticmethod(lambda k: 0.0)}))
    monkeypatch.setattr(maintenance.alerts, "send", lambda text, key=None, every_h=6.0: sent.append(key) or True)
    monkeypatch.setattr(maintenance.alerts, "heartbeat", lambda: None)

    def k8s_get(path):
        if fail_k8s:
            raise RuntimeError("429 Too Many Requests")
        return {"items": []} if path.endswith("backups") else {"data": {"last_success": "2099-01-01T00:00:00+00:00"}}
    monkeypatch.setattr(maintenance.k8s, "get", k8s_get)
    fn = getattr(maintenance.health_step, "__wrapped__", maintenance.health_step)
    return fn, fake, sent


def test_project_error_not_paged_twice(monkeypatch):
    rows = {"IN ('ERROR','CANCELLED'":
            [{"workflow_uuid": "project-p1", "name": "project_workflow", "status": "ERROR", "application_version": "x"}],
            "SELECT 1 FROM studio.alerts WHERE key": [{"?column?": 1}],
            "count(*) AS n FROM studio.boots": [{"n": 0}]}
    fn, _, sent = _health(monkeypatch, rows)
    fn()
    assert not any(k and k.startswith("wf:project-p1") for k in sent)


def test_backup_read_failure_needs_two_strikes(monkeypatch):
    rows = {"count(*) AS n FROM studio.boots": [{"n": 0}]}
    fn, fake, sent = _health(monkeypatch, rows, fail_k8s=True)
    fn()
    assert "health:backup" not in sent  # one 429 is a blip
    fn()
    assert "health:backup" in sent


def test_llm_trouble_alert(monkeypatch):
    rows = {"count(*) AS n FROM studio.boots": [{"n": 0}],
            "data ? 'llm_failure'": [{"truncated": 1, "failed": 3}],
            "coalesce(sum(usd), 0) AS usd": [{"usd": 0.97}]}
    fn, _, sent = _health(monkeypatch, rows)
    fn()
    assert "llm:trouble" in sent


def test_llm_trouble_quiet_below_threshold(monkeypatch):
    rows = {"count(*) AS n FROM studio.boots": [{"n": 0}],
            "data ? 'llm_failure'": [{"truncated": 0, "failed": 3}]}  # one call that exhausted every tier
    fn, _, sent = _health(monkeypatch, rows)
    fn()
    assert "llm:trouble" not in sent


def test_project_error_without_own_page_is_still_paged(monkeypatch):
    rows = {"IN ('ERROR','CANCELLED'":
            [{"workflow_uuid": "project-p2", "name": "project_workflow", "status": "ERROR", "application_version": "x"},
             {"workflow_uuid": "project-p3", "name": "project_workflow", "status": "CANCELLED", "application_version": "x"}],
            "count(*) AS n FROM studio.boots": [{"n": 0}]}
    fn, _, sent = _health(monkeypatch, rows)
    fn()
    assert "wf:project-p2:ERROR" in sent and "wf:project-p3:CANCELLED" in sent


def test_strike_resets_on_success_and_never_raises(monkeypatch):
    from studio import maintenance
    fake = _AlertDB({})
    monkeypatch.setattr(maintenance, "db", type("D", (), {"q": staticmethod(fake.q), "q1": staticmethod(fake.q1)}))
    assert maintenance._strike("k", True) == 1 and maintenance._strike("k", True) == 2
    assert maintenance._strike("k", False) == 0 and fake.strikes["strike:k"] == 0

    def boom(*a):
        raise RuntimeError("db blip")
    monkeypatch.setattr(maintenance, "db", type("D", (), {"q": staticmethod(boom), "q1": staticmethod(boom)}))
    assert maintenance._strike("k", True) == 1 and maintenance._strike("k", False) == 0


def test_llm_writes_one_failure_event_per_failed_try(monkeypatch):
    import sys
    sys.path.insert(0, "tests")
    from test_llm_stream import FakeResp, LENGTH_EMPTY, OK
    from studio import llm
    events = []
    monkeypatch.setattr(llm, "_check_budget", lambda *a, **k: None)
    monkeypatch.setattr(llm.db, "add_spend", lambda *a, **k: None)
    monkeypatch.setattr(llm.db, "event", lambda pid, kind, msg, **k: events.append(k.get("data")))
    monkeypatch.setattr(llm, "secret", lambda name: "k")
    seq = [FakeResp(lines=LENGTH_EMPTY), FakeResp(lines=OK)]
    monkeypatch.setattr(llm.httpx, "stream", lambda *a, **k: seq.pop(0))
    llm.chat([{"role": "user", "content": "x"}], model="anthropic/m", project_id="p", role="designer", max_tokens=100)
    assert [e["llm_failure"] for e in events] == ["truncated"]


def test_paused_project_reminder(monkeypatch):
    from datetime import datetime, timezone
    rows = {"count(*) AS n FROM studio.boots": [{"n": 0}],
            "status='paused' AND updated_at": [{"id": "p7", "title": "t", "updated_at": datetime.now(timezone.utc)}]}
    fn, _, sent = _health(monkeypatch, rows)
    fn()
    assert "paused-remind:p7" in sent


# ---------------------------------------------------------------- gate advisor + progress loop (2026-11-16)
def _rv(overall="concerns", prior=(), findings=()):
    return {"overall": overall, "prior": list(prior), "findings": list(findings)}


def _f(sev, title, fid=None):
    return {"id": fid, "severity": sev, "title": title, "explanation": f"why {title}\nsecond line"}


def test_merge_ledger_ids_stable_missing_prior_open_and_rounds_open():
    from studio.workflow import merge_ledger
    l1 = merge_ledger([], _rv(findings=[_f("critical", "a", "N1"), _f("major", "b", "N1"), _f("minor", "c")]), 1)
    assert [f["id"] for f in l1] == ["F1", "F2", "F3"]  # server ids: duplicate / missing reviewer ids renumbered
    assert all(f["status"] == "open" and f["rounds_open"] == 1 and f["first_round"] == 1 for f in l1)
    # round 2: F1 fixed, F2 not mentioned (=> open, fail safe), F3 rebuttal accepted, one new finding
    l2 = merge_ledger(l1, _rv(prior=[{"id": "F1", "status": "fixed", "note": "ok"},
                                     {"id": "F3", "status": "rebuttal_accepted"}],
                              findings=[_f("major", "d", "F2")]), 2)
    by = {f["id"]: f for f in l2}
    assert by["F1"]["status"] == "fixed" and by["F2"]["status"] == "open" and by["F2"]["rounds_open"] == 2
    assert by["F3"]["status"] == "rebuttal_accepted" and by["F4"]["title"] == "d" and by["F4"]["first_round"] == 2
    assert l1[1]["rounds_open"] == 1  # pure: the previous ledger is not mutated
    # round 3: an unknown status counts as open; closed findings stay closed; ids never reused
    l3 = merge_ledger(l2, _rv(prior=[{"id": "F2", "status": "maybe"}, {"id": "F4", "status": "open"},
                                     {"id": "F1", "status": "open"}], findings=[_f("minor", "e")]), 3)
    by = {f["id"]: f for f in l3}
    assert by["F2"]["rounds_open"] == 3 and by["F4"]["rounds_open"] == 2 and by["F1"]["status"] == "fixed"
    assert by["F5"]["title"] == "e" and len({f["id"] for f in l3}) == len(l3)
    # an unavailable review changes no status and adds nothing
    l4 = merge_ledger(l3, {"overall": "unavailable", "findings": []}, 4)
    assert [(f["id"], f["status"], f["rounds_open"]) for f in l4] == [(f["id"], f["status"], f["rounds_open"]) for f in l3]


def test_prior_for_review_carries_rebuttal_from_risks():
    from studio.workflow import merge_ledger, prior_for_review
    ledger = merge_ledger([], _rv(findings=[_f("major", "seed count too low"), _f("major", "other")]), 1)
    plan = {"risks": ["reviewer finding F1 rejected because 12 seeds is the cap", "unrelated risk"]}
    prior = prior_for_review(ledger, plan)
    assert prior[0]["designer_rebuttal"].startswith("reviewer finding F1") and prior[1]["designer_rebuttal"] == ""
    assert set(prior[0]) == {"id", "severity", "title", "explanation", "designer_rebuttal"}


def test_design_feedback_sections_and_cap():
    from studio.workflow import FEEDBACK_CAP, design_feedback, merge_ledger
    l1 = merge_ledger([], _rv(findings=[_f("major", "open-one"), _f("critical", "fixed-one"), _f("major", "rebutted")]), 1)
    l2 = merge_ledger(l1, _rv(prior=[{"id": "F2", "status": "fixed"}, {"id": "F3", "status": "rebuttal_accepted"}]), 2)
    fb = design_feedback(l2)
    assert "OPEN findings" in fb and "F1 [major] open-one" in fb and "open for 2 rounds" in fb
    fixed_part = fb.split("must not regress")[1].split("REBUTTALS")[0]
    assert "F2 fixed-one: why fixed-one" in fixed_part and "second line" not in fixed_part
    assert "REBUTTALS the reviewer accepted" in fb and "F3 rebutted" in fb
    big = merge_ledger([], _rv(findings=[{"severity": "major", "title": "t" * 200, "explanation": "x" * 2000}] * 40), 1)
    assert len(design_feedback(big)) <= FEEDBACK_CAP


def _ledger(n_block, rounds_open=1):
    return [{"id": f"F{i + 1}", "severity": "major", "status": "open", "rounds_open": rounds_open, "title": "t"}
            for i in range(n_block)]


@pytest.mark.parametrize("counts,ledger,overall,rnd,spend,want", [
    ([3], _ledger(3), "concerns", 1, 0, "redesign"),                 # first reviewed round with blocking findings
    ([3, 2, 1], _ledger(1), "concerns", 3, 0, "redesign"),           # shrinking
    ([3, 3], _ledger(3), "concerns", 2, 0, "redesign"),              # ONE non-improving round allowed
    ([3, 3, 3], _ledger(3), "concerns", 3, 0, "advise"),             # plateau twice
    ([3, 4, 5], _ledger(5), "concerns", 3, 0, "advise"),             # getting worse
    ([2], _ledger(2, rounds_open=3), "concerns", 4, 0, "advise"),    # stuck finding
    ([3], _ledger(3), "unavailable", 1, 0, "gate"),
    ([0], _ledger(0), "sound", 1, 0, "gate"),
    ([3], _ledger(3), "concerns", 1, 25.0, "gate"),                  # over the design-loop budget
    ([3, 2], _ledger(2), "concerns", 8, 0, "gate"),                  # max rounds
])
def test_loop_decision_table(counts, ledger, overall, rnd, spend, want):
    from studio.workflow import loop_decision
    d = loop_decision(counts, ledger, overall, rnd, spend, 20.0, 8)
    assert d["action"] == want, d
    assert d["reason"]


def test_loop_decision_fixed_design_and_minor_only():
    from studio.workflow import loop_decision
    assert loop_decision([3], _ledger(3), "concerns", 1, 0, 20, 8, fixed=True)["action"] == "gate"
    minor = [{"id": "F1", "severity": "minor", "status": "open", "rounds_open": 5}]
    assert loop_decision([0], minor, "concerns", 2, 0, 20, 8)["action"] == "gate"


def test_clamp_recommendation():
    from studio.workflow import clamp_recommendation
    crit = [{"id": "F1", "severity": "critical", "status": "open"}, {"id": "F2", "severity": "major", "status": "fixed"}]
    r = clamp_recommendation({"action": "approve", "rationale": "fine", "addresses": ["F1", "F9"]}, crit)
    assert r["action"] is None and "F1" in r["clamped"] and r["addresses"] == ["F1"]
    crit[0]["status"] = "fixed"
    assert clamp_recommendation({"action": "approve", "rationale": "fine"}, crit)["action"] == "approve"
    assert clamp_recommendation({"action": "revise", "revise_note": "  "}, crit)["action"] is None
    r = clamp_recommendation({"action": "revise", "revise_note": "use 12 seeds"}, crit)
    assert r["action"] == "revise" and r["revise_note"] == "use 12 seeds"
    assert clamp_recommendation({"action": "approve", "revise_note": "x"}, crit)["revise_note"] == ""
    assert clamp_recommendation("garbage", [])["action"] is None
    assert clamp_recommendation({"action": "launch"}, [])["action"] is None


def _cpu_plan(**kw):
    p = {"compute": {"kind": "cpu"}, "estimate": {"gpu_usd": 0, "gpu_usd_max": 0}, "design_round": 1}
    p.update(kw)
    return p


def test_auto_approve_check_refusals():
    from studio.workflow import auto_approve_check
    ok = dict(plan=_cpu_plan(), review={"overall": "sound"}, ledger=[], rec={"action": "approve"},
              family={"possible_duplicates": []}, visibility="private", enabled=True)
    assert auto_approve_check(**ok) is None
    assert auto_approve_check(**{**ok, "enabled": False}) == "auto-approve is off"
    gpu = _cpu_plan(compute={"kind": "gpu"}, estimate={"gpu_usd": 5, "gpu_usd_max": 9})
    assert auto_approve_check(**{**ok, "plan": gpu})
    assert auto_approve_check(**{**ok, "plan": _cpu_plan(estimate={"gpu_usd_max": 0.5})})
    assert auto_approve_check(**{**ok, "ledger": _ledger(1)}) == "open critical/major findings"
    assert auto_approve_check(**{**ok, "review": {"overall": "concerns"}})
    assert auto_approve_check(**{**ok, "rec": {"action": None}})
    assert auto_approve_check(**{**ok, "family": {"possible_duplicates": [{"id": "p0"}]}})
    assert auto_approve_check(**{**ok, "visibility": "public"})


def test_auto_approve_default_off_and_step_skips(monkeypatch):
    import dataclasses
    from studio import config, workflow
    monkeypatch.delenv("ARCHLAB_AUTO_APPROVE_CPU", raising=False)
    assert config.Settings().auto_approve_cpu is False
    monkeypatch.setenv("ARCHLAB_AUTO_APPROVE_CPU", "1")
    assert config.Settings().auto_approve_cpu is True
    monkeypatch.setattr(workflow, "S", dataclasses.replace(workflow.S, auto_approve_cpu=False))
    touched = []
    monkeypatch.setattr(workflow.db, "project", lambda pid: touched.append(pid))
    fn = getattr(workflow.step_auto_approve, "__wrapped__", workflow.step_auto_approve)
    assert fn("p", 1, _cpu_plan(), {"action": "approve"}) is False and not touched


def test_auto_approve_step_when_enabled(monkeypatch):
    import dataclasses
    from studio import workflow
    monkeypatch.setattr(workflow, "S", dataclasses.replace(workflow.S, auto_approve_cpu=True))
    arts = {"design/plan-review-r2.json": {"overall": "sound"}, "design/findings-r2.json": [],
            "family-check.json": {"possible_duplicates": []}}
    monkeypatch.setattr(workflow, "_load_json", lambda pid, n: arts.get(n))
    monkeypatch.setattr(workflow.db, "project", lambda pid: {"visibility": "private", "title": "t"})
    events, sent = [], []
    monkeypatch.setattr(workflow.db, "event", lambda pid, kind, msg, **k: events.append((kind, k.get("actor"))))
    monkeypatch.setattr(workflow.alerts, "send", lambda text, key=None, every_h=6.0: sent.append(key) or True)
    fn = getattr(workflow.step_auto_approve, "__wrapped__", workflow.step_auto_approve)
    assert fn("p", 2, _cpu_plan(), {"action": "approve"}) is True
    assert ("audit", "policy:auto-cpu") in events and sent == ["auto-approve:p:2"]
    gpu = _cpu_plan(compute={"kind": "gpu"}, estimate={"gpu_usd": 3, "gpu_usd_max": 7})
    assert fn("p", 2, gpu, {"action": "approve"}) is False
    arts["design/findings-r2.json"] = _ledger(1)
    assert fn("p", 2, _cpu_plan(), {"action": "approve"}) is False and len(sent) == 1


def _art_store(monkeypatch, workflow, store=None):
    store = {} if store is None else store
    monkeypatch.setattr(workflow, "_art_json", lambda pid, n, o: store.__setitem__(n, json.loads(json.dumps(o))))
    monkeypatch.setattr(workflow, "_load_json", lambda pid, n: store.get(n))
    monkeypatch.setattr(workflow, "_replayed", lambda pid, n: store.get(n))
    monkeypatch.setattr(workflow.db, "event", lambda *a, **k: None)
    return store


def test_plan_review_writes_ledger_and_passes_prior(monkeypatch):
    from studio import workflow
    store = _art_store(monkeypatch, workflow)
    seen = []

    def review(pid, plan, prior=None):
        seen.append(prior)
        return _rv(findings=[_f("major", "x")]) if not prior else _rv(prior=[{"id": "F1", "status": "fixed"}])
    monkeypatch.setattr(workflow.roles, "plan_review", review)
    fn = getattr(workflow.step_plan_review, "__wrapped__", workflow.step_plan_review)
    fn("p", {"risks": []}, 1)
    assert store["design/findings-r1.json"][0]["id"] == "F1" and seen == [[]]
    fn("p", {"risks": ["reviewer finding F1 rejected because no"]}, 2)
    assert seen[1][0]["id"] == "F1" and "rejected because" in seen[1][0]["designer_rebuttal"]
    assert store["design/findings-r2.json"][0]["status"] == "fixed"


def test_replay_returns_saved_artefacts_without_model_call(monkeypatch):
    from studio import workflow
    store = _art_store(monkeypatch, workflow, {
        "design/plan-review-r1.json": _rv(findings=[_f("major", "x")]),
        "design/recommendation-r1.json": {"action": "approve", "rationale": "saved", "round": 1}})

    def boom(*a, **k):
        raise AssertionError("model called on replay")
    monkeypatch.setattr(workflow.roles, "plan_review", boom)
    monkeypatch.setattr(workflow.roles, "gate_advise", boom)
    rv = getattr(workflow.step_plan_review, "__wrapped__", workflow.step_plan_review)
    rec = getattr(workflow.step_gate_recommend, "__wrapped__", workflow.step_gate_recommend)
    assert rv("p", {}, 1)["findings"][0]["title"] == "x"
    assert store["design/findings-r1.json"][0]["id"] == "F1"  # crash between saves: the ledger is rebuilt, no call
    assert rec("p", 1)["rationale"] == "saved"


def test_advisor_clamped_and_failure_saved_as_null(monkeypatch):
    from studio import workflow
    store = _art_store(monkeypatch, workflow, {
        "design/plan-r1.json": _cpu_plan(), "design/findings-r1.json": [{"id": "F1", "severity": "critical", "status": "open"}]})
    monkeypatch.setattr(workflow.roles, "gate_advise", lambda *a: {"action": "approve", "rationale": "looks fine"})
    fn = getattr(workflow.step_gate_recommend, "__wrapped__", workflow.step_gate_recommend)
    assert fn("p", 1)["action"] is None and store["design/recommendation-r1.json"]["clamped"]
    monkeypatch.setattr(workflow.roles, "gate_advise", lambda *a: (_ for _ in ()).throw(ValueError("no JSON")))
    out = fn("p", 2)
    assert out["action"] is None and "no JSON" in out["rationale"] and "design/recommendation-r2.json" in store


def test_recommend_degrades_to_null_on_outage_and_budget(mstep, monkeypatch):
    wf, log, _ = mstep
    monkeypatch.setattr(wf, "step_gate_recommend", lambda pid, rnd: (_ for _ in ()).throw(wf.llm.ModelUnavailable("down")))
    out = wf._recommend("p", 3)
    assert out["action"] is None and out["round"] == 3 and not any(x[0] == "park" for x in log)
    monkeypatch.setattr(wf, "step_gate_recommend", lambda pid, rnd: (_ for _ in ()).throw(wf.llm.BudgetExceeded("cap")))
    assert wf._recommend("p", 3)["action"] is None


def test_loop_decide_step_reads_artefacts(monkeypatch):
    import dataclasses
    from studio import workflow
    l1 = [{"id": "F1", "severity": "major", "status": "open", "rounds_open": 1, "title": "a", "explanation": "e"},
          {"id": "F2", "severity": "major", "status": "open", "rounds_open": 1, "title": "b", "explanation": "e"}]
    l2 = [dict(l1[0], status="fixed"), dict(l1[1], rounds_open=2)]
    _art_store(monkeypatch, workflow, {"design/findings-r1.json": l1, "design/findings-r2.json": l2,
                                       "design/plan-review-r2.json": {"overall": "concerns"}})
    monkeypatch.setattr(workflow, "S", dataclasses.replace(workflow.S, design_loop_llm_usd=20.0))
    monkeypatch.setattr(workflow.db, "q1", lambda sql, *a: {"s": 3.0})
    fn = getattr(workflow.step_loop_decide, "__wrapped__", workflow.step_loop_decide)
    d = fn("p", 2, 1)
    assert d["action"] == "redesign" and d["n_blocking"] == 1 and "F2" in d["feedback"] and not d["review_missing"]
    monkeypatch.setattr(workflow.db, "q1", lambda sql, *a: {"s": 21.0})
    assert fn("p", 2, 1)["action"] == "gate"
    assert fn("p", 2, 2, True)["action"] == "gate"
    # the cap is per gate cycle: spend before the cycle's baseline does not count
    assert fn("p", 2, 1, False, 15.0)["action"] == "redesign"
    assert fn("p", 2, 1, False, 1.0)["action"] == "gate"  # $20 since the cycle started (one round may overshoot)


def test_design_spend_mark_reads_design_roles(monkeypatch):
    from studio import workflow
    seen = []
    monkeypatch.setattr(workflow.db, "q1", lambda sql, *a: seen.append((sql, a)) or {"s": 7.5})
    monkeypatch.setattr(workflow.db, "event", lambda *a, **k: None)
    fn = getattr(workflow.step_design_spend_mark, "__wrapped__", workflow.step_design_spend_mark)
    assert fn("p", 3) == 7.5
    sql, args = seen[0]
    assert "kind='llm'" in sql and args == ("p", list(workflow.DESIGN_ROLES))


def test_gate_open_text_carries_recommendation_and_link(monkeypatch):
    from studio import workflow
    pages, events = [], []
    monkeypatch.setattr(workflow.db, "set_project", lambda *a, **k: None)
    monkeypatch.setattr(workflow.db, "event", lambda pid, kind, msg, **k: events.append((msg, k.get("data"))))
    monkeypatch.setattr(workflow.db, "project", lambda pid: {"title": "t"})
    monkeypatch.setattr(workflow.alerts, "send", lambda text, key=None, every_h=6.0: pages.append((text, key)))
    gate = getattr(workflow.step_gate_open, "__wrapped__", workflow.step_gate_open)
    rec = {"action": "revise", "rationale": "R" * 500}
    gate("p9", _cpu_plan(design_round=4), 1, False, rec, "plateau", 2)
    text, key = pages[0]
    assert key == "gate-open:p9:4:2" and "REVISE" in text and "R" * 300 in text and "R" * 301 not in text
    assert text.endswith(f"{workflow.S.public_url}/p/p9")
    assert "plateau" in events[0][0] and events[0][1]["recommendation"] == "revise" and events[0][1]["round"] == 4
    gate("p9", _cpu_plan(), 0, False, None)
    assert "no recommendation" in pages[1][0]


def test_gate_record_logs_advisor_agreement(monkeypatch):
    from studio import workflow
    events = []
    monkeypatch.setattr(workflow.db, "event", lambda pid, kind, msg, **k: events.append(k.get("data")))
    fn = getattr(workflow.step_gate_record, "__wrapped__", workflow.step_gate_record)
    fn("p", {"decision": "approve", "actor": "user:o", "round": 2}, {"action": "approve"})
    fn("p", {"decision": "reject", "actor": "user:o"}, {"action": "approve"})
    fn("p", {"decision": "reject", "actor": "user:o"}, None)
    assert [e["agrees_with_advisor"] for e in events] == [True, False, None] and events[0]["round"] == 2


# --- the workflow body, driven with scripted steps ---------------------------------------------------------
def _drive(monkeypatch, decisions, recs, msgs, auto=False, fixed=False):
    """Run project_workflow's body with every step stubbed. decisions: loop decisions per reviewed round;
    recs: advisor replies (dict or Exception) per call; msgs: gate messages returned by DBOS.recv."""
    import inspect
    from studio import workflow as wf
    log = []
    decisions, recs, msgs = list(decisions), list(recs), list(msgs)
    monkeypatch.setattr(wf.db, "project", lambda pid: {"mode": "fixture:x" if fixed else "normal"})
    monkeypatch.setattr(wf, "step_frame", lambda pid: {"title": "t", "claim": "c"})
    monkeypatch.setattr(wf, "step_scout", lambda pid, fr: {"overlap": "NOVEL"})
    monkeypatch.setattr(wf, "step_design",
                        lambda pid, fr, sc, rnd, fb: log.append(("design", rnd, fb)) or _cpu_plan(design_round=rnd))
    monkeypatch.setattr(wf, "step_plan_review", lambda pid, plan, rnd: log.append(("review", rnd)) or {})

    def decide(pid, rnd, cycle_start, fixed_, base):
        a = decisions.pop(0)
        log.append(("decide", rnd, cycle_start))
        log.append(("base", rnd, base))
        return {"action": a, "reason": f"r{rnd}", "n_blocking": 1, "review_missing": False, "feedback": f"FB{rnd}"}
    monkeypatch.setattr(wf, "step_loop_decide", decide)
    marks = iter([1.5, 9.25, 30.0])
    monkeypatch.setattr(wf, "step_design_spend_mark", lambda pid, cs: log.append(("mark", cs)) or next(marks))

    def rec(pid, rnd):
        r = recs.pop(0)
        log.append(("advise", rnd))
        if isinstance(r, Exception):
            raise r
        return r
    monkeypatch.setattr(wf, "step_gate_recommend", rec)
    monkeypatch.setattr(wf, "step_advisor_revise",
                        lambda pid, rnd, r, fb: log.append(("advisor-revise", rnd)) or "ADV:" + r["revise_note"])
    monkeypatch.setattr(wf, "step_auto_approve", lambda pid, rnd, plan, r: auto)
    monkeypatch.setattr(wf, "step_gate_open", lambda pid, plan, n, miss, r, why, cycle:
                        log.append(("gate", plan["design_round"], (r or {}).get("action"), cycle)))
    monkeypatch.setattr(wf, "step_gate_stale", lambda pid, m, rnd: log.append(("stale", m.get("round"), rnd)))
    monkeypatch.setattr(wf, "step_gate_record", lambda pid, m, r: log.append(("record", m["decision"], m["actor"])))
    monkeypatch.setattr(wf, "step_finalize_design", lambda pid, rnd: log.append(("finalize", rnd)))
    monkeypatch.setattr(wf.DBOS, "recv", lambda topic, timeout_seconds: msgs.pop(0) if msgs else None)
    monkeypatch.setattr(wf.DBOS, "sleep", lambda s: None)
    monkeypatch.setattr(wf, "step_model_wait", lambda *a: None)

    def seal1(pid, plan):
        log.append(("seal1", plan["design_round"]))
        raise wf.Stop("STOPPED", "end of test")
    monkeypatch.setattr(wf, "step_seal1", seal1)
    for n in ("step_fail", "step_cleanup", "step_final_seal"):
        monkeypatch.setattr(wf, n, lambda *a, **k: None)
    monkeypatch.setattr(wf, "step_report", lambda pid, verdict, reason="", plain=False: {"verdict": verdict})
    inspect.unwrap(wf.project_workflow)("p1")
    return log


def test_body_redesigns_while_progress_then_gates_with_recommendation(monkeypatch):
    log = _drive(monkeypatch, ["redesign", "redesign", "gate"], [{"action": "approve", "rationale": "ok"}],
                 [{"decision": "approve", "actor": "user:o", "round": 3}])
    assert [x for x in log if x[0] == "design"] == [("design", 1, ""), ("design", 2, "FB1"), ("design", 3, "FB2")]
    assert ("gate", 3, "approve", 1) in log and ("seal1", 3) in log and ("finalize", 3) in log


def test_body_advisor_failure_still_opens_gate(monkeypatch):
    from studio import workflow as wf
    log = _drive(monkeypatch, ["advise"], [wf.llm.BudgetExceeded("cap")],
                 [{"decision": "reject", "actor": "user:o", "round": 1}])
    assert ("gate", 1, None, 1) in log and ("record", "reject", "user:o") in log


def test_body_advisor_revise_applied_once_per_cycle(monkeypatch):
    revise = {"action": "revise", "rationale": "x", "revise_note": "use more seeds"}
    log = _drive(monkeypatch, ["advise", "advise"], [revise, revise],
                 [{"decision": "approve", "actor": "user:o", "round": 2}])
    assert ("advisor-revise", 1) in log and ("design", 2, "ADV:use more seeds") in log
    assert ("gate", 2, "revise", 1) in log and [x[0] for x in log].count("advisor-revise") == 1


def test_body_owner_revise_starts_new_cycle(monkeypatch):
    revise = {"action": "revise", "rationale": "x", "revise_note": "n"}
    log = _drive(monkeypatch, ["advise", "advise", "advise", "gate"], [revise, revise, revise, {"action": None}],
                 [{"decision": "revise", "actor": "user:o", "note": "longer training", "round": 2},
                  {"decision": "approve", "actor": "user:o", "round": 4}])
    assert ("decide", 3, 3) in log  # the loop restarts at the round after the owner's revise
    # ... with a fresh spend baseline, recorded by a step when each cycle starts
    assert [x for x in log if x[0] == "mark"] == [("mark", 1), ("mark", 3)]
    assert [x[2] for x in log if x[0] == "base"] == [1.5, 1.5, 9.25, 9.25]
    owner_fb = [x[2] for x in log if x[0] == "design" and x[1] == 3][0]
    assert "longer training" in owner_fb and "(binding)" in owner_fb and "FB2" in owner_fb
    assert [x[0] for x in log].count("advisor-revise") == 2  # once per gate cycle
    assert [x for x in log if x[0] == "gate"] == [("gate", 2, "revise", 1), ("gate", 4, None, 2)]


def test_body_ignores_stale_round_message(monkeypatch):
    log = _drive(monkeypatch, ["gate"], [{"action": "approve", "rationale": "ok"}],
                 [{"decision": "approve", "actor": "user:o", "round": 7},
                  {"decision": "approve", "actor": "user:o", "round": 1}])
    assert ("stale", 7, 1) in log and [x[0] for x in log].count("record") == 1 and ("seal1", 1) in log


def test_body_legacy_message_without_round_accepted(monkeypatch):
    log = _drive(monkeypatch, ["gate"], [{"action": None}], [{"decision": "approve", "actor": "user:o"}])
    assert ("seal1", 1) in log and not any(x[0] == "stale" for x in log)


def test_body_auto_approve_skips_gate(monkeypatch):
    log = _drive(monkeypatch, ["gate"], [{"action": "approve", "rationale": "ok"}], [], auto=True)
    assert not any(x[0] == "gate" for x in log) and ("record", "approve", "policy:auto-cpu") in log
    assert ("seal1", 1) in log


def test_body_fixed_design_never_advisor_revises(monkeypatch):
    revise = {"action": "revise", "rationale": "x", "revise_note": "n"}
    log = _drive(monkeypatch, ["advise"], [revise], [{"decision": "approve", "actor": "user:o", "round": 1}], fixed=True)
    assert not any(x[0] == "advisor-revise" for x in log) and ("gate", 1, "revise", 1) in log
