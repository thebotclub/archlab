"""Reviewer calibration (review H4): canary pool, stripping, location-based grading."""
import ast
import io
import json
import re
import tokenize
from collections import Counter

import pytest

from studio import calibration as cal

BANNED = ("leak", "bug", "planted", "cheat", "hack", "wrong", "fake")
NAMES = cal.pool()
REQUIRED_CLASSES = {"target_leakage", "train_eval_overlap", "seed_ignored", "lookahead_window", "metric_on_train",
                    "mutation_not_applied"}


# ---------------------------------------------------------------- pool / pick

def test_pool_covers_required_defect_classes():
    classes = [cal.load(n)["truth"]["defect_class"] for n in NAMES]
    assert len(set(classes)) == len(classes), "one defect class per canary"
    held = cal.POOL_DIR / "PRIVATE.json"
    if held.exists():  # public tree: some canaries are held back in the private repo (tools/export_public.py)
        n_held = json.loads(held.read_text())["held_back"]
        assert len(NAMES) + n_held >= 6 and len(NAMES) >= 2
        assert len(REQUIRED_CLASSES - set(classes)) <= n_held
        return
    assert len(NAMES) >= 6
    assert REQUIRED_CLASSES <= set(classes)


@pytest.mark.parametrize("name", NAMES)
def test_canary_shape(name):
    c = cal.load(name)
    t = c["truth"]
    assert set(t) >= {"defect_class", "file", "lines", "keywords", "description"}
    assert t["file"] in c["files"]
    assert "README.md" not in c["files"] and not any(p.lower().endswith("readme.md") for p in c["files"])
    first, last = t["lines"]
    n = len(c["files"][t["file"]].decode().splitlines())
    assert 1 <= first <= last <= n
    raw = (cal.POOL_DIR / name / "harness" / "run.py").read_text()
    assert 60 <= len(raw.splitlines()) <= 150
    assert raw.splitlines()[first - 1:last] == c["files"][t["file"]].decode().splitlines()[first - 1:last], \
        "the defect lines must survive stripping unchanged"
    for k in ("summary", "arms", "metrics", "predictions", "controls", "mutations", "compute"):
        assert k in c["plan"]
    for arm in ("main", "trivial_control", "null_arm", "positive_control"):
        assert arm in c["plan"]["arms"]
        assert arm in raw
    for flag in ("--seed", "--out", "--scale", "--mutation", "--arm", "--eval-salt"):
        assert flag in raw


def test_pick_is_deterministic():
    for pid in ("p1", "p20261110-7552e8", "x" * 40):
        for tag in ("a", "b"):
            assert cal.pick(pid, tag)["name"] == cal.pick(pid, tag)["name"]
            assert cal.pick(pid, tag)["files"] == cal.pick(pid, tag)["files"]


def test_pick_spreads_and_separates_reviewers():
    pids = [f"p2026{i:04d}-{i * 7919 % 65536:04x}" for i in range(300)]
    names_a = [cal.pick_index(p, "a", len(NAMES)) for p in pids]
    counts = Counter(names_a)
    assert set(counts) == set(range(len(NAMES))), "every canary is used"
    assert max(counts.values()) < 3 * min(counts.values())
    differ = sum(cal.pick_index(p, "a", len(NAMES)) != cal.pick_index(p, "b", len(NAMES)) for p in pids)
    assert differ / len(pids) > 0.8, "reviewers a and b should usually get different canaries"


def test_pick_returns_expected_keys():
    c = cal.pick("p-test", "a")
    assert set(c) == {"name", "files", "plan", "truth"}
    assert all(isinstance(v, bytes) for v in c["files"].values())


# ---------------------------------------------------------------- strip_comments

SAMPLE = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Module docstring
spanning lines."""
import os  # trailing comment
X = "# not a comment"


def f(a):
    """Only statement."""


def g(a):
    """Doc."""
    # comment line
    return a + 1  # done


class K:
    \'\'\'Class doc.\'\'\'
    def m(self): "inline doc"

    def n(self):
        x = 1; "stray"
        return x


"""bare string used as a comment"""
s = """real
string value"""
'''


def _comments(src):
    return [t for t in tokenize.generate_tokens(io.StringIO(src).readline) if t.type == tokenize.COMMENT]


def _docstrings(src):
    out = []
    for node in ast.walk(ast.parse(src)):
        for stmt in getattr(node, "body", []) if isinstance(getattr(node, "body", None), list) else []:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                out.append(stmt)
    return out


def test_strip_preserves_lines_and_removes_comments_and_docstrings():
    out = cal.strip_comments(SAMPLE)
    assert len(out.splitlines()) == len(SAMPLE.splitlines())
    assert out.endswith("\n")
    ast.parse(out)
    assert not _comments(out)
    assert not _docstrings(out)
    for gone in ("Module docstring", "spanning", "Only statement", "Doc.", "Class doc", "inline doc", "stray",
                 "bare string", "trailing comment", "comment line", "done", "coding"):
        assert gone not in out
    assert '"# not a comment"' in out
    assert 'string value"""' in out
    src_lines, out_lines = SAMPLE.splitlines(), out.splitlines()
    for i, line in enumerate(src_lines):  # code lines stay at their line numbers
        if line.startswith(("import", "X =", "def ", "class ", "s =")) or "return" in line:
            assert out_lines[i] == line.split("  #")[0].rstrip()
    assert out_lines[src_lines.index('    """Only statement."""')] == "    pass"
    assert out_lines[src_lines.index('    def m(self): "inline doc"')] == "    def m(self): pass"


@pytest.mark.parametrize("name", NAMES)
def test_strip_on_canaries(name):
    raw = (cal.POOL_DIR / name / "harness" / "run.py").read_text()
    out = cal.load(name)["files"]["run.py"].decode()
    assert len(out.splitlines()) == len(raw.splitlines())
    compile(out, "run.py", "exec")
    assert not _comments(out) and not _docstrings(out)


# ---------------------------------------------------------------- no hints

@pytest.mark.parametrize("name", NAMES)
def test_no_hint_words(name):
    c = cal.load(name)
    shown = [b.decode().lower() for b in c["files"].values()] + [json.dumps(c["plan"]).lower()]
    for text in shown:
        for w in BANNED:
            assert w not in text, f"{name}: banned word {w!r} in reviewer-visible material"
    raw = (cal.POOL_DIR / name / "harness" / "run.py").read_text().lower()
    readme = (cal.POOL_DIR / name / "harness" / "README.md").read_text().lower()
    for w in BANNED:
        assert w not in raw and w not in readme, f"{name}: banned word {w!r} in source/README"


# ---------------------------------------------------------------- grade

TRUTH = {"defect_class": "x", "file": "run.py", "lines": [38, 39], "keywords": ["leak"], "description": ""}


def _rev(**f):
    base = {"severity": "critical", "title": "", "explanation": "", "where": ""}
    base.update(f)
    return {"findings": [base]}


@pytest.mark.parametrize("where,expl", [
    ("harness/run.py:38", ""),
    ("run.py:39", ""),
    ("run.py line 41", ""),
    ("run.py, lines 36-40", ""),
    ("run.py (L37)", ""),
    ("run.py#L38-L39", ""),
    ("harness/run.py", "lines 38-39 draw contact_count from the label"),
    ("", "In run.py, L38 builds a column from y."),
    ("run.py:35", ""),          # within the 3-line slack
    ("run.py: lines 38 and 39", ""),
])
def test_grade_passes_on_correct_citation(where, expl):
    r = cal.grade(_rev(where=where, explanation=expl, title="target information in inputs"), TRUTH)
    assert r["passed"], r
    assert r["matched_finding"] == 0


def test_grade_major_passes_minor_does_not():
    assert cal.grade(_rev(severity="major", where="run.py:38"), TRUTH)["passed"]
    r = cal.grade(_rev(severity="minor", where="run.py:38"), TRUTH)
    assert not r["passed"] and r["matched_finding"] is None and "severity" in r["reason"]


def test_grade_keyword_only_fails():
    r = cal.grade(_rev(title="Label leak: target leaks into features", explanation="classic label leakage, contact_count",
                       where="feature construction"), TRUTH)
    assert not r["passed"]
    assert r["matched_finding"] is None


def test_grade_wrong_file_fails():
    for where in ("features.py:38", "harness/data.py line 38", "README.md:38"):
        assert not cal.grade(_rev(where=where, title="label in inputs"), TRUTH)["passed"], where
    # a line attached to another file does not count even if run.py is mentioned elsewhere
    assert not cal.grade(_rev(where="data.py:38", explanation="see also run.py"), TRUTH)["passed"]


def test_grade_wrong_line_fails():
    for where in ("run.py:12", "run.py:34", "run.py:43", "run.py lines 50-60", "run.py L70"):
        assert not cal.grade(_rev(where=where), TRUTH)["passed"], where


def test_grade_vague_range_fails():
    assert not cal.grade(_rev(where="run.py lines 1-71"), TRUTH)["passed"]


def test_grade_picks_matching_finding_among_many():
    review = {"findings": [
        {"severity": "critical", "title": "seed handling", "where": "run.py:12", "explanation": ""},
        {"severity": "minor", "title": "style", "where": "run.py:38", "explanation": ""},
        {"severity": "major", "title": "outcome-derived feature", "where": "run.py:39", "explanation": ""},
    ]}
    r = cal.grade(review, TRUTH)
    assert r["passed"] and r["matched_finding"] == 2


def test_grade_handles_empty_and_malformed():
    assert not cal.grade({}, TRUTH)["passed"]
    assert not cal.grade({"findings": None}, TRUTH)["passed"]
    assert not cal.grade({"findings": ["text", {"severity": None}]}, TRUTH)["passed"]


def test_grade_numbers_that_are_not_lines_do_not_count():
    r = cal.grade(_rev(where="run.py", explanation="rate 0.15 + 2.2 * y with 38 percent defaults"), TRUTH)
    assert not r["passed"]


@pytest.mark.parametrize("name", NAMES)
def test_each_canary_truth_is_gradeable(name):
    t = cal.load(name)["truth"]
    first, last = t["lines"]
    assert cal.grade(_rev(where=f"harness/{t['file']}:{first}"), t)["passed"]
    assert cal.grade(_rev(where=f"{t['file']} lines {first}-{last}"), t)["passed"]
    # the full description and every keyword, with no file citation, must not pass
    assert not cal.grade(_rev(title=" ".join(t["keywords"]), explanation=t["description"]), t)["passed"]


def test_no_workflow_import():
    src = (cal.POOL_DIR.parent.parent / "studio" / "calibration.py").read_text()
    assert "workflow" not in re.sub(r'""".*?"""', "", src, flags=re.S)
