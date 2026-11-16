#!/usr/bin/env python3
"""Build the public source tree (no history) from a commit of this repo (open-source hygiene, phase A).

    python tools/export_public.py OUT_DIR [--config public-export.toml] [--rev HEAD] [--dry-run]
                                  [--report FILE] [--repo .] [--gitleaks PATH] [--release]

* Takes the files of REV (default HEAD) straight from git, so uncommitted or ignored files never ship.
* A file ships iff it matches an `include` pattern and no `exclude` pattern of the config, and does not
  belong to a canary listed under [canaries].private (those stay in the private ops repo; the public tree
  gets fixtures/canaries/PRIVATE.json with only their count).
* Every file that would ship is scanned with tools/secret_scan.py BEFORE anything is written, with the
  built-in rules plus the config's [scan].deny patterns: any finding (secret, private-infrastructure
  identifier or denied term) fails the export (exit 1) and nothing is written.
* Every file that would ship must be of an allow-listed type ([export.types]): a text suffix/name whose
  content really is UTF-8 text (so the scanner reads all of it), or an explicit binary_files pattern (shipped
  unscanned, listed in the report). Anything else fails the export before anything is written.
* With --gitleaks, the written tree is also scanned by that gitleaks binary; a finding fails the export
  and leaves an EXPORT-FAILED marker in OUT_DIR (the directory is not deleted). --release makes this pass
  mandatory: without a gitleaks binary (--gitleaks, $ARCHLAB_GITLEAKS or PATH) it refuses to start.
* OUT_DIR must not exist or be empty. --dry-run writes nothing except the --report file.
Patterns: `**` matches any number of path segments, `*` and `?` stay within one segment."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import secret_scan  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CANARY_DIR = "fixtures/canaries"


def glob_to_regex(pat: str) -> re.Pattern:
    out, i = [], 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


@dataclass
class Plan:
    rev: str
    commit: str
    included: list[str] = field(default_factory=list)
    excluded: dict[str, str] = field(default_factory=dict)     # path -> reason
    generated: dict[str, bytes] = field(default_factory=dict)  # extra files written into the public tree
    modes: dict[str, str] = field(default_factory=dict)


def load_config(path: Path) -> dict:
    cfg = tomllib.loads(path.read_text(encoding="utf-8"))
    exp = cfg.get("export", {})
    if not exp.get("include"):
        raise SystemExit(f"{path}: [export].include is empty - refusing to guess what is public")
    types = exp.get("types", {})
    if not types.get("text_suffixes"):
        raise SystemExit(f"{path}: [export.types].text_suffixes is empty - refusing to guess which file types ship")
    return {"include": [glob_to_regex(p) for p in exp["include"]],
            "exclude": [(p, glob_to_regex(p)) for p in exp.get("exclude", [])],
            "private_canaries": list(cfg.get("canaries", {}).get("private", [])),
            "text_suffixes": {s.lower() for s in types["text_suffixes"]},
            "text_names": set(types.get("text_names", [])),
            "binary_files": [(p, glob_to_regex(p)) for p in types.get("binary_files", [])]}


def check_types(cfg: dict, files: dict[str, bytes]) -> tuple[dict[str, str], list[str]]:
    """Every shipped file must be an allow-listed text type (and really be text, so the scanner can read all of
    it) or match an explicit binary_files pattern (shipped unscanned; listed in the report).
    Returns ({path: problem}, [allow-listed binary paths])."""
    problems, binaries = {}, []
    for path, data in files.items():
        name = path.rsplit("/", 1)[-1]
        suffix = ("." + name.rsplit(".", 1)[1].lower()) if "." in name.lstrip(".") else ""
        if any(rx.match(path) for _, rx in cfg["binary_files"]):
            binaries.append(path)
        elif suffix in cfg["text_suffixes"] or name in cfg["text_names"]:
            try:
                data.decode("utf-8")
                if b"\x00" in data:
                    raise UnicodeDecodeError("utf-8", data, 0, 1, "NUL byte")
            except UnicodeDecodeError:
                problems[path] = "allow-listed text type but content is not UTF-8 text"
        else:
            problems[path] = f"file type {suffix or name!r} is not on the export allow-list"
    return problems, binaries


def _git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True, check=True).stdout


def list_rev(repo: Path, rev: str) -> list[tuple[str, str, str]]:
    """[(mode, sha, path)] of every blob in rev."""
    out = []
    for rec in _git(repo, "ls-tree", "-r", "-z", "--full-tree", rev).split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, typ, sha = meta.decode().split()
        out.append((mode, typ, sha, path.decode()))
    bad = [p for m, t, _, p in out if t != "blob" or m == "120000"]
    if bad:
        raise SystemExit(f"refusing: submodules/symlinks are not exportable: {bad[:5]}")
    return [(m, s, p) for m, _, s, p in out]


def read_blobs(repo: Path, shas: list[str]) -> list[bytes]:
    raw = _git(repo, "cat-file", "--batch", data="".join(s + "\n" for s in shas).encode())
    blobs, pos = [], 0
    for _ in shas:
        nl = raw.index(b"\n", pos)
        size = int(raw[pos:nl].split()[2])
        blobs.append(raw[nl + 1:nl + 1 + size])
        pos = nl + 1 + size + 1
    return blobs


def plan_export(repo: Path, cfg: dict, rev: str = "HEAD") -> tuple[Plan, dict[str, bytes]]:
    commit = _git(repo, "rev-parse", rev).decode().strip()
    plan = Plan(rev=rev, commit=commit)
    entries = list_rev(repo, commit)
    priv = set(cfg["private_canaries"])
    keep: list[tuple[str, str, str]] = []
    for mode, sha, path in entries:
        parts = path.split("/")
        if path.startswith(CANARY_DIR + "/") and len(parts) > 3 and parts[2] in priv:
            plan.excluded[path] = f"private canary {parts[2]}"
        elif not any(rx.match(path) for rx in cfg["include"]):
            plan.excluded[path] = "not in include list"
        else:
            hit = next((p for p, rx in cfg["exclude"] if rx.match(path)), None)
            if hit:
                plan.excluded[path] = f"exclude {hit}"
            else:
                keep.append((mode, sha, path))
    blobs = read_blobs(repo, [s for _, s, _ in keep])
    files = {}
    for (mode, _, path), data in zip(keep, blobs):
        plan.included.append(path)
        plan.modes[path] = mode
        files[path] = data
    held = sorted({p.split("/")[2] for p, r in plan.excluded.items() if r.startswith("private canary")})
    if held:
        plan.generated[f"{CANARY_DIR}/PRIVATE.json"] = (json.dumps(
            {"held_back": len(held),
             "note": "Calibration canaries held in the private ops repo so reviewers cannot have seen them. "
                     "The mechanism (studio/calibration.py) is public; the held-back set rotates."},
            indent=1) + "\n").encode()
    return plan, files


def report_text(plan: Plan, findings: list, type_problems: dict[str, str] | None = None,
                binaries: list[str] | None = None) -> str:
    type_problems, binaries = type_problems or {}, set(binaries or [])
    lines = ["# public export dry-run report", f"source rev: {plan.rev} ({plan.commit[:12]})",
             f"included: {len(plan.included)} files (+{len(plan.generated)} generated), "
             f"of which {len(binaries)} allow-listed binary (not scanned)",
             f"excluded: {len(plan.excluded)} files", f"scanner findings in included files: {len(findings)}",
             f"file-type violations: {len(type_problems)}", "", "## included"]
    lines += [f"+ {p}" + ("   (binary, allow-listed, not scanned)" if p in binaries else "") for p in plan.included]
    lines += [f"+ {p}   (generated)" for p in plan.generated]
    lines += ["", "## excluded"] + [f"- {p}   [{r}]" for p, r in sorted(plan.excluded.items())]
    if type_problems:
        lines += ["", "## file-type violations"] + [f"! {p}: {r}" for p, r in sorted(type_problems.items())]
    if findings:
        lines += ["", "## scanner findings (redacted)"]
        lines += [f"! [{f.kind}] {f.rule}: {f.path}:{f.line} {f.redacted}" for f in findings]
    return "\n".join(lines) + "\n"


def find_gitleaks(explicit: str | None) -> str | None:
    cand = explicit or os.environ.get("ARCHLAB_GITLEAKS") or shutil.which("gitleaks")
    return cand if cand and Path(cand).is_file() else None


def write_tree(out: Path, plan: Plan, files: dict[str, bytes]) -> None:
    for path, data in list(files.items()) + list(plan.generated.items()):
        dest = out / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        if plan.modes.get(path) == "100755":
            os.chmod(dest, 0o755)


def run_gitleaks(binary: str, out: Path) -> int:
    rep = out.parent / (out.name + ".gitleaks.json")
    r = subprocess.run([binary, "dir", "--redact", "--no-banner", "-f", "json", "-r", str(rep), str(out)],
                       capture_output=True, text=True)
    sys.stderr.write(r.stderr[-2000:])
    return r.returncode


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out")
    ap.add_argument("--config", default=str(ROOT / "public-export.toml"))
    ap.add_argument("--rev", default="HEAD")
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report")
    ap.add_argument("--gitleaks", help="path to a gitleaks binary for a second scan of the written tree "
                                       "(default for --release: $ARCHLAB_GITLEAKS, then gitleaks on PATH)")
    ap.add_argument("--release", action="store_true",
                    help="a tree meant for publication: the gitleaks pass is mandatory (fails if gitleaks is missing)")
    a = ap.parse_args(argv)
    out = Path(a.out)
    if a.release and a.dry_run:
        print("refusing: --release writes a tree; drop --dry-run", file=sys.stderr)
        return 2
    gitleaks = find_gitleaks(a.gitleaks) if (a.release or a.gitleaks) else None
    if a.gitleaks and not gitleaks:
        print(f"refusing: gitleaks binary not found at {a.gitleaks}", file=sys.stderr)
        return 2
    if a.release and not gitleaks:
        print("refusing: --release needs gitleaks (--gitleaks PATH, $ARCHLAB_GITLEAKS or on PATH)", file=sys.stderr)
        return 2
    if not a.dry_run and out.exists() and any(out.iterdir()):
        print(f"refusing: {out} exists and is not empty", file=sys.stderr)
        return 2
    cfg = load_config(Path(a.config))
    plan, files = plan_export(Path(a.repo), cfg, a.rev)
    type_problems, binaries = check_types(cfg, {**files, **plan.generated})
    extra = secret_scan.load_deny_config(Path(a.config))  # [scan].deny: private names/addresses, never in code
    texts = [(p, d) for p, d in list(files.items()) + list(plan.generated.items()) if p not in binaries]
    findings = secret_scan.dedupe(secret_scan.scan_files(texts, extra))
    text = report_text(plan, findings, type_problems, binaries)
    if a.report:
        Path(a.report).write_text(text, encoding="utf-8")
    print(f"included {len(plan.included)} (+{len(plan.generated)} generated, {len(binaries)} allow-listed binary), "
          f"excluded {len(plan.excluded)}, findings {len(findings)}, type violations {len(type_problems)}")
    for p, r in sorted(type_problems.items()):
        print(f"! type: {p}: {r}", file=sys.stderr)
    for f in findings:
        print(f"! [{f.kind}] {f.rule}: {f.path}:{f.line} {f.redacted}", file=sys.stderr)
    if findings or type_problems:
        print("EXPORT FAILED: files that would ship were flagged; nothing was written", file=sys.stderr)
        return 1
    if a.dry_run:
        return 0
    out.mkdir(parents=True, exist_ok=True)
    write_tree(out, plan, files)
    if gitleaks and run_gitleaks(gitleaks, out) != 0:
        (out / "EXPORT-FAILED").write_text("gitleaks flagged the exported tree; do not publish it\n")
        print("EXPORT FAILED: gitleaks flagged the written tree (see EXPORT-FAILED)", file=sys.stderr)
        return 1
    print(f"exported {plan.commit[:12]} -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
