"""Reviewer calibration (review H4): a rotating pool of canary harnesses, each with one unnamed defect, graded by
where the reviewer says the defect is (file + line), never by keywords.

    canary = pick(project_id, tag)       # deterministic per (project, reviewer tag)
    ... show canary["files"] + canary["plan"] to the reviewer ...
    result = grade(review, canary["truth"])   # {"passed", "matched_finding", "reason"}

Pool layout: fixtures/canaries/<name>/{harness/run.py, harness/README.md, plan.json, truth.json}. README.md is
never shown, and comments and docstrings are stripped from every .py file (line numbers preserved, so
truth.json's line range stays valid against the numbered listing the reviewer sees).

This module must not import studio.workflow (workflow imports it)."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import tokenize
from pathlib import Path

POOL_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "canaries"
LINE_SLACK = 3          # a citation may be this many lines outside the truth range
MAX_CITED_SPAN = 20     # a cited range wider than this is too vague to count ("lines 1-150")
PASS_SEVERITIES = {"critical", "major"}


# ---------------------------------------------------------------- pool

def pool(pool_dir: Path | None = None) -> list[str]:
    """Names of all canaries (sorted, so the pick order is stable)."""
    d = pool_dir or POOL_DIR
    return sorted(p.name for p in d.iterdir() if (p / "truth.json").is_file() and (p / "harness").is_dir())


def _h(*parts: str) -> int:
    return int.from_bytes(hashlib.sha256("\x1f".join(parts).encode()).digest()[:8], "big")


def pick_index(project_id: str, tag: str, n: int) -> int:
    """Base offset from the project, plus a per-tag offset. Tags whose offsets differ mod n always get different
    canaries within one project (true for "a"/"b" with the current pool of 6), and the pair rotates across
    projects."""
    return (_h("project", project_id) + _h("tag", tag)) % n


def load(name: str, pool_dir: Path | None = None) -> dict:
    """The reviewer-facing form of one canary: stripped .py sources, no README, plus plan and truth."""
    d = (pool_dir or POOL_DIR) / name
    hdir = d / "harness"
    files: dict[str, bytes] = {}
    for f in sorted(hdir.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(hdir).as_posix()
        if f.name.lower() == "readme.md" or "__pycache__" in rel:
            continue
        data = f.read_bytes()
        if f.suffix == ".py":
            data = strip_comments(data.decode()).encode()
        files[rel] = data
    return {"name": name, "files": files, "plan": json.loads((d / "plan.json").read_text()),
            "truth": json.loads((d / "truth.json").read_text())}


def pick(project_id: str, tag: str, pool_dir: Path | None = None) -> dict:
    """Deterministically choose a canary for (project_id, tag). Returns {"name", "files", "plan", "truth"}."""
    names = pool(pool_dir)
    if not names:
        raise RuntimeError(f"no calibration canaries under {pool_dir or POOL_DIR}")
    return load(names[pick_index(project_id, tag, len(names))], pool_dir)


# ---------------------------------------------------------------- stripping

def _docstring_nodes(tree: ast.AST) -> list[tuple[ast.Expr, list]]:
    """Every bare string-literal statement (docstrings and stray string 'comments') with the body it sits in."""
    out = []
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody", "handlers"):
            body = getattr(node, field, None)
            if not isinstance(body, list):
                continue
            for stmt in body:
                if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                        and isinstance(stmt.value.value, str)):
                    out.append((stmt, body))
    return out


def strip_comments(py_source: str) -> str:
    """Remove comments and docstrings, keeping every line at its original line number (removed lines become
    blank; a docstring that was a block's only statement becomes `pass`). Output always parses if the input did."""
    trailing_nl = py_source.endswith("\n")
    lines = py_source.splitlines()
    n_lines = len(lines)

    # 1. comments (tokenize knows a '#' inside a string is not a comment); columns are str offsets
    cuts: dict[int, int] = {}
    for tok in tokenize.generate_tokens(io.StringIO(py_source).readline):
        if tok.type == tokenize.COMMENT:
            cuts[tok.start[0]] = tok.start[1]
    for ln, col in cuts.items():
        lines[ln - 1] = lines[ln - 1][:col].rstrip()

    # 2. docstrings / bare strings (ast columns are UTF-8 byte offsets)
    src = "\n".join(lines) + "\n"
    tree = ast.parse(src)
    for stmt, body in sorted(_docstring_nodes(tree), key=lambda sb: -sb[0].lineno):
        first, last = stmt.lineno, stmt.end_lineno
        b_first = lines[first - 1].encode()
        b_last = lines[last - 1].encode()
        prefix = b_first[:stmt.col_offset].decode()
        suffix = b_last[stmt.end_col_offset:].decode()
        alone = len(body) == 1
        if prefix.strip() == "" and suffix.strip() in ("", ";"):
            for ln in range(first, last + 1):
                lines[ln - 1] = ""
            if alone:
                lines[first - 1] = prefix + "pass"
        else:  # shares a line with code, e.g. `def f(): "doc"` or `x = 1; "doc"`
            lines[first - 1] = prefix + ("pass" if alone else "None") + suffix
            for ln in range(first + 1, last + 1):
                lines[ln - 1] = ""

    out = [ln.rstrip() for ln in lines]
    assert len(out) == n_lines
    return "\n".join(out) + ("\n" if trailing_nl else "")


# ---------------------------------------------------------------- grading

_NUM = r"(\d{1,5})"
_RANGE = rf"{_NUM}(?:\s*(?:-|–|—|to|through|and)\s*{_NUM})?"
_FILE = r"([A-Za-z0-9_./\\-]+\.[A-Za-z0-9]{1,5})"
# "run.py:42", "run.py:40-45", "run.py#L42", "run.py line 42", "run.py, lines 40-45", "run.py (L42)", "run.py@42"
_FILE_REF = re.compile(
    rf"{_FILE}\s*(?::|#|@|,|\()?\s*(?:(?:lines?|ll?\.|ln\.?)\s*|L)?{_RANGE}(?:\s*:\s*\d+)?",
    re.IGNORECASE)
# bare "line 42", "lines 40-45", "L42", "l. 42", "ln 42"
_BARE_REF = re.compile(rf"(?:\b(?:lines?|ll?\.|ln\.?)\s*{_RANGE}|\bL{_NUM}(?:\s*-\s*L?{_NUM})?\b)", re.IGNORECASE)


def _span(a: str, b: str | None) -> tuple[int, int]:
    s, e = int(a), int(b) if b else int(a)
    return (s, e) if s <= e else (e, s)


def line_refs(text: str) -> tuple[list[tuple[str, int, int]], list[tuple[int, int]]]:
    """(file-attached refs [(basename, start, end)], bare refs [(start, end)]) found in free text."""
    attached, bare = [], []
    rest = text
    for m in _FILE_REF.finditer(text):
        fname = re.split(r"[\\/]", m.group(1))[-1]
        if not re.search(r"[A-Za-z]", fname.rsplit(".", 1)[-1]):  # "0.5" etc. is a number, not a file
            continue
        s, e = _span(m.group(2), m.group(3))
        attached.append((fname, s, e))
        rest = rest.replace(m.group(0), " " * len(m.group(0)), 1)
    for m in _BARE_REF.finditer(rest):
        a, b = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        bare.append(_span(a, b))
    return attached, bare


def _mentions_file(text: str, fname: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9_]){re.escape(fname)}(?![A-Za-z0-9_])", text) is not None


MAX_REFS_PER_FINDING = 3
MAX_TOTAL_SPAN = 30
# Also: findings beyond the first MAX_FINDINGS_GRADED are ignored, so listing every line cannot pass.
MAX_FINDINGS_GRADED = 12


def grade(review: dict, truth: dict) -> dict:
    """Pass iff some critical/major finding cites truth["file"] AND a line (or a range of at most MAX_CITED_SPAN
    lines) overlapping [first - LINE_SLACK, last + LINE_SLACK]. Line refs attached to another file never count.
    A bare line ref ("line 42", "L42") counts only if the same finding names the truth file somewhere."""
    fname = truth["file"].replace("\\", "/").split("/")[-1]
    first, last = truth["lines"]
    lo, hi = first - LINE_SLACK, last + LINE_SLACK
    findings = (review.get("findings") or [])[:MAX_FINDINGS_GRADED]
    near = None
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "")).strip().lower()
        text = "\n".join(str(f.get(k) or "") for k in ("where", "title", "explanation"))
        attached, bare = line_refs(text)
        own = [(s, e) for (fn, s, e) in attached if fn == fname]
        cands = own + (bare if (own or _mentions_file(text, fname)) else [])
        # review 2 (H4 precision): a "shotgun" finding citing many places, or a huge total span, proves nothing
        if len(cands) > MAX_REFS_PER_FINDING or sum(e - s + 1 for s, e in cands) > MAX_TOTAL_SPAN:
            continue
        hit = any(s <= hi and e >= lo and (e - s) <= MAX_CITED_SPAN for s, e in cands)
        if hit and sev in PASS_SEVERITIES:
            return {"passed": True, "matched_finding": i,
                    "reason": f"finding {i} ({sev}) cites {fname} within lines {lo}-{hi}"}
        if hit and near is None:
            near = (i, sev)
    if near is not None:
        return {"passed": False, "matched_finding": None,
                "reason": f"finding {near[0]} locates the defect but has severity '{near[1]}' (needs critical or major)"}
    return {"passed": False, "matched_finding": None,
            "reason": f"no critical/major finding cites {fname} within lines {lo}-{hi} ({len(findings)} finding(s))"}
