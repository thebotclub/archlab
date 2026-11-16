#!/usr/bin/env python3
"""Secret + infrastructure-identifier scanner (open-source hygiene, phase A).

    python tools/secret_scan.py tree [DIR]            # scan files under DIR (default: repo root)
    python tools/secret_scan.py history [REPO]        # scan every added line in `git log -p --all`
    python tools/secret_scan.py ... --json OUT.json   # also write findings as JSON
    python tools/secret_scan.py ... --deny REGEX --deny-config public-export.toml   # extra deny terms

Never prints a matched value: every finding carries only the first 4 characters and the length.
Two classes of rule:
  secret - credentials (private keys, AWS/GCP/IBM/GitHub/Stripe/HuggingFace/npm/Slack/Telegram/sk- keys,
           JWTs, passwords in URLs, unquoted password/secret values in config files, 1Password refs,
           high-entropy strings assigned to secret-looking names)
  infra  - identifiers that must not ship in a public tree: cloud resource/account IDs, private, tailnet and
           public IPv4 and IPv6 addresses (documentation ranges excepted), *.ts.net names, GCP service
           accounts, gs:// and s3:// paths, e-mail addresses (example/noreply domains excepted), chat IDs,
           internal hostnames/host paths and ssh hop chains
A line containing the marker `secret-scan: allow` is skipped (use for documented placeholders only).
Exit code: 0 = clean, 1 = findings, 2 = usage error. Pure stdlib so the export tool and tests can use it."""
from __future__ import annotations

import argparse
import ipaddress
import json
import math
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Iterable, Iterator

ALLOW_MARKER = "secret-scan: allow"
SECTION_REF = re.compile(r"(?i)(?:\bsection|\bsec\.|§)\s*$")
_PUBLIC_PEM_KINDS = ("CERTIFICATE", "PUBLIC KEY")
_B64_LINE = re.compile(r"^[A-Za-z0-9+/]{1,76}={0,2}$")
_INLINE_PUBLIC_PEM = re.compile(r"-----BEGIN (CERTIFICATE|PUBLIC KEY)-----(.*?)-----END \1-----")


def _public_pem_body_lines(lines: list[str]) -> set[int]:
    """Line indexes of the base64 body of COMPLETE multi-line CERTIFICATE / PUBLIC KEY blocks. A block without
    its END line, or with any non-base64 line inside, is not exempted (it could hide anything)."""
    out: set[int] = set()
    i = 0
    while i < len(lines):
        kind = next((k for k in _PUBLIC_PEM_KINDS if lines[i].strip() == f"-----BEGIN {k}-----"), None)
        if kind is None:
            i += 1
            continue
        j = i + 1
        while j < len(lines) and _B64_LINE.match(lines[j].strip()):
            j += 1
        if j < len(lines) and lines[j].strip() == f"-----END {kind}-----" and j > i + 1:
            out.update(range(i + 1, j))
        i = j if j > i else i + 1
    return out


def _inline_public_pem_spans(line: str) -> list[tuple[int, int]]:
    """Spans of complete inline PEM public blocks (e.g. JSON strings with escaped newlines)."""
    return [m.span(2) for m in _INLINE_PUBLIC_PEM.finditer(line)]
MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv"}
BINARY_SUFFIXES = {".woff", ".woff2", ".ttf", ".otf", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".tsr",
                   ".gz", ".zip", ".tar", ".whl", ".pyc", ".so", ".dll", ".exe", ".bin", ".npy", ".npz", ".pt"}


@dataclass(frozen=True)
class Rule:
    name: str
    kind: str              # "secret" | "infra"
    pattern: re.Pattern
    group: int = 0         # which regex group is the sensitive value
    min_entropy: float = 0.0
    paths: re.Pattern | None = None              # only files whose path matches (None = all files)
    check: Callable[[str], bool] | None = None   # extra validation of the matched value


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


# RFC 5737 / RFC 3849 documentation ranges: always fine to publish
_DOC_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                    "2001:db8::/32"))


def _ip(val: str):
    try:
        return ipaddress.ip_address(val)
    except ValueError:
        return None


def _public_ipv4(val: str) -> bool:
    ip = _ip(val)
    return (ip is not None and ip.version == 4 and ip.is_global and not ip.is_multicast
            and not any(ip in n for n in _DOC_NETS))


def _ipv6(val: str) -> bool:
    ip = _ip(val)
    if ip is None or ip.version != 6 or ip.is_loopback or ip.is_unspecified or any(ip in n for n in _DOC_NETS):
        return False
    return sum(1 for g in val.split(":") if g) >= 3   # "a::b" is a Python slice far more often than an address


SAFE_EMAIL_DOMAIN = re.compile(r"(?i)(?:^|\.)(?:example\.(?:com|org|net)|example|invalid|test|localhost|"
                               r"users\.noreply\.github\.com)$")
SAFE_EMAIL_LOCAL = re.compile(r"(?i)^(?:no-?reply|donotreply|do-not-reply)$")


def _reportable_email(val: str) -> bool:
    local, _, domain = val.rpartition("@")
    if SAFE_EMAIL_LOCAL.match(local) or domain.lower().startswith("noreply.") or SAFE_EMAIL_DOMAIN.search(domain):
        return False
    return not domain.lower().endswith("thebot.club")  # reported by org-domain-email instead


RULES: tuple[Rule, ...] = (
    Rule("private-key", "secret", _r(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    Rule("aws-access-key-id", "secret", _r(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16})\b"), 1),
    Rule("aws-secret-access-key", "secret",
         _r(r"(?i)aws.{0,20}secret.{0,20}['\"=:\s]([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"), 1),
    Rule("gcp-api-key", "secret", _r(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 1),
    Rule("gcp-service-account-key", "secret", _r(r"\"private_key_id\"\s*:\s*\"([0-9a-f]{40})\""), 1),
    Rule("github-token", "secret", _r(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,})\b"), 1),
    Rule("github-fine-grained-pat", "secret", _r(r"\b(github_pat_[A-Za-z0-9_]{60,})\b"), 1),
    Rule("telegram-bot-token", "secret", _r(r"(?<![\w:])(\d{8,10}:[A-Za-z0-9_\-]{35})(?![\w-])"), 1),
    Rule("sk-api-key", "secret", _r(r"(?<![\w-])(sk-(?:ant-|proj-|or-)?[A-Za-z0-9_\-]{20,})"), 1),
    Rule("slack-token", "secret", _r(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b"), 1),
    Rule("jwt", "secret", _r(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"), 1),
    Rule("password-in-url", "secret",
         _r(r"\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@'\"<>{}$]{1,64}:([^/\s@'\"<>{}$]{3,128})@[\w.\-]+"), 1),
    Rule("onepassword-ref", "secret", _r(r"\b(op://[A-Za-z0-9 _\-./]+)"), 1),
    Rule("ibm-cloud-api-key", "secret",
         _r(r"(?i)ibm.{0,20}api.?key.{0,10}['\"=:\s]([A-Za-z0-9_\-]{44})(?![A-Za-z0-9_\-])"), 1),
    Rule("generic-secret-assignment", "secret",
         _r(r"(?i)\b(?:password|passwd|secret|token|api_?key|apikey|access_?key)\b[\w]*\s*[:=]\s*['\"]"
            r"([A-Za-z0-9+/_\-=.]{16,})['\"]"), 1, min_entropy=3.5),
    Rule("stripe-live-key", "secret", _r(r"\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b"), 1),
    Rule("huggingface-token", "secret", _r(r"\b(hf_[A-Za-z0-9]{30,})\b"), 1),
    Rule("npm-token", "secret", _r(r"\b(npm_[A-Za-z0-9]{36})\b"), 1),
    # unquoted YAML/INI-style values of keys that END in password/secret (so secretName:, secretKeyRef: pass)
    Rule("config-unquoted-secret", "secret",
         _r(r"(?i)^\s*-?\s*[\w.\-]*(?:password|passwd|pwd|secret)\s*[:=]\s*([^\s'\"#{}\[\]$<>|&*!%@`][^\s#]{5,})\s*(?:#.*)?$"),
         1, paths=_r(r"(?i)(?:\.ya?ml|\.env|\.ini|\.cfg|\.conf|\.properties|\.toml|(?:^|/)\.env[\w.\-]*)$")),
    # ---- infrastructure identifiers
    Rule("ibm-vpc-resource-id", "infra",
         _r(r"\b([0-9a-z]{4}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b"), 1),
    Rule("ibm-resource-group-id", "infra",
         _r(r"(?i)resource.?group[^\n]{0,40}?['\"=:\s]([0-9a-f]{32})\b"), 1),
    Rule("cloud-account-id", "infra", _r(r"(?i)account.?id[^\n]{0,20}?['\"=:\s]([0-9a-f]{32})\b"), 1),
    Rule("private-ipv4", "infra",
         _r(r"(?<![\d.])((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))"
            r"\.\d{1,3}\.\d{1,3})(?![\d.])"), 1),
    Rule("telegram-chat-id", "infra", _r(r"(?i)(?<![a-z])chat(?:_?id)?\w*['\"]?\s*[,=:]\s*['\"]?(-?\d{6,})\b"), 1),
    Rule("internal-node-hostname", "infra", _r(r"\b((?:max|mini)\d+-tracks)\b"), 1),
    Rule("internal-host-path", "infra",
         _r(r"\b((?:max|mini|hub|dev|hq)\d*:/(?:mnt|home|srv|data|var)/\S*)"), 1),
    Rule("org-domain-email", "infra", _r(r"\b([A-Za-z0-9._%+\-]+@thebot\.club)\b"), 1),
    Rule("email-address", "infra",
         _r(r"(?<![\w.%+\-])([A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,})\b"), 1, check=_reportable_email),
    Rule("tailnet-hostname", "infra", _r(r"\b((?:[a-z0-9\-]+\.)+ts\.net)\b", re.IGNORECASE), 1),
    Rule("gcp-service-account", "infra", _r(r"\b([a-z0-9\-]+@[a-z0-9\-]+\.iam\.gserviceaccount\.com)\b"), 1),
    Rule("bucket-path", "infra", _r(r"\b((?:gs|s3)://[A-Za-z0-9][A-Za-z0-9._\-]{1,62}(?:/[^\s'\"`)]*)?)"), 1),
    Rule("public-ipv4", "infra", _r(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?!\w|\.\d)"), 1,
         check=_public_ipv4),
    Rule("ipv6-address", "infra",
         _r(r"(?<![\w:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:.])"), 1, check=_ipv6),
    Rule("ssh-hop-internal-host", "infra",
         # options: "-x" or "-x value" (value never starts with "-"), bounded and unambiguous (no ReDoS)
         _r(r"\bssh[ \t]+(?:-[^\s-]\S*[ \t]+(?:[^\s-]\S*[ \t]+)??){0,8}(?:[\w.\-]+@)?((?:max|mini)\d+|dev|hq|hub)\b(?!\.)"), 1),
)

# strings that look like secrets but are placeholders / documented examples
PLACEHOLDER = re.compile(r"(?i)^(?:x{4,}|\*{4,}|<[^>]*>|\$\{?[A-Z_]+\}?|changeme|example|dummy|redacted|password|"
                         r"secret|pass|user|test|fake)")
HIGH_ENTROPY = re.compile(r"(?<![A-Za-z0-9+/_\-])([A-Za-z0-9+/_\-]{32,}={0,2})(?![A-Za-z0-9+/_\-])")
HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")
SECRETISH_CONTEXT = re.compile(r"(?i)(key|token|secret|passw|bearer|auth|credential)")


def redact(value: str) -> str:
    return f"{value[:4]}…(len={len(value)})"


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


@dataclass(frozen=True)
class Finding:
    rule: str
    kind: str
    path: str
    line: int
    redacted: str
    commit: str = ""

    def key(self) -> tuple:
        return (self.rule, self.path, self.redacted)


def deny_rules(patterns: Iterable[str]) -> tuple[Rule, ...]:
    """Extra case-insensitive deny patterns (e.g. names/addresses kept in the private export config, so the
    public scanner source never has to contain them). Reported as infra rule `deny-term`."""
    return tuple(Rule("deny-term", "infra", re.compile(f"({p})", re.IGNORECASE), 1) for p in patterns)


def load_deny_config(path: Path) -> tuple[Rule, ...]:
    """[scan].deny from a TOML file (public-export.toml)."""
    import tomllib
    return deny_rules(tomllib.loads(path.read_text(encoding="utf-8")).get("scan", {}).get("deny", []))


def scan_text(text: str, path: str, commit: str = "", line_offsets: list[int] | None = None,
              extra: tuple[Rule, ...] = ()) -> list[Finding]:
    """Scan one blob of text. line_offsets maps text line index -> real line number (history mode)."""
    out: list[Finding] = []
    lines = text.splitlines()
    public_body = _public_pem_body_lines(lines)
    for i, line in enumerate(lines):
        if i in public_body:  # base64 body of a complete CERTIFICATE / PUBLIC KEY block: public by definition
            continue
        if ALLOW_MARKER in line or len(line) > 20_000:
            continue
        lineno = line_offsets[i] if line_offsets else i + 1
        hit_spans: list[tuple[int, int]] = []
        for rule in RULES + extra:
            if rule.paths is not None and not rule.paths.search(path):
                continue
            for m in rule.pattern.finditer(line):
                val = m.group(rule.group)
                if rule.min_entropy and entropy(val) < rule.min_entropy:
                    continue
                if rule.check is not None and not rule.check(val):
                    continue
                if rule.name == "public-ipv4" and SECTION_REF.search(line[max(0, m.start(1) - 12):m.start(1)]):
                    continue  # "section 2.1.3.2" / "RFC 9162 §2.1.3.2": a document section number, not an address
                if rule.name in ("password-in-url", "generic-secret-assignment", "config-unquoted-secret") \
                        and PLACEHOLDER.match(val):
                    continue
                out.append(Finding(rule.name, rule.kind, path, lineno, redact(val), commit))
                hit_spans.append(m.span(rule.group))
        # high-entropy strings next to a secret-looking word, not already reported, not plain hex digests
        for m in HIGH_ENTROPY.finditer(line):
            val = m.group(1)
            if any(a <= m.start(1) < b for a, b in hit_spans) or HEX_ONLY.match(val):
                continue
            if entropy(val) < 4.5 or not SECRETISH_CONTEXT.search(line):
                continue
            if any(a <= m.start(1) < b for a, b in _inline_public_pem_spans(line)):
                continue  # inside an inline (escaped) PEM public key: public by definition
            if "/" in val and val.count("/") >= 2 and not val.endswith("="):  # paths / URLs, not keys
                continue
            if val.startswith("sha256:") or "sha256" in line[max(0, m.start(1) - 12):m.start(1)]:
                continue
            out.append(Finding("high-entropy-near-secret-word", "secret", path, lineno, redact(val), commit))
    return out


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def iter_tree(root: Path) -> Iterator[tuple[str, bytes]]:
    for p in sorted(root.rglob("*")):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.suffix.lower() in BINARY_SUFFIXES or p.stat().st_size > MAX_FILE_BYTES:
            continue
        yield p.relative_to(root).as_posix(), p.read_bytes()


def scan_files(files: Iterable[tuple[str, bytes]], extra: tuple[Rule, ...] = ()) -> list[Finding]:
    out: list[Finding] = []
    for rel, data in files:
        if Path(rel).suffix.lower() in BINARY_SUFFIXES or _is_binary(data):
            continue
        out.extend(scan_text(data.decode("utf-8", "replace"), rel, extra=extra))
    return out


def scan_tree(root: Path, extra: tuple[Rule, ...] = ()) -> list[Finding]:
    return scan_files(iter_tree(root), extra)


def scan_history(repo: Path, extra: tuple[Rule, ...] = ()) -> list[Finding]:
    """Every line ADDED by any commit reachable from any ref (git log -p --all, incl. merges' first parent)."""
    proc = subprocess.run(["git", "-C", str(repo), "log", "--all", "-p", "--no-color", "--no-ext-diff",
                           "--format=@@COMMIT %H", "--unified=0", "--diff-filter=ACMR"],
                          capture_output=True, check=True)
    out: list[Finding] = []
    commit = path = ""
    lines: list[str] = []
    nums: list[int] = []
    cur = 0

    def flush():
        if lines and path:
            out.extend(scan_text("\n".join(lines), path, commit[:12], nums, extra))
        lines.clear()
        nums.clear()

    for raw in proc.stdout.decode("utf-8", "replace").splitlines():
        if raw.startswith("@@COMMIT "):
            flush()
            commit, path = raw.split()[1], ""
        elif raw.startswith("+++ "):
            flush()
            path = raw[6:] if raw.startswith("+++ b/") else ""
            if Path(path).suffix.lower() in BINARY_SUFFIXES:
                path = ""
        elif raw.startswith("@@ "):
            m = re.match(r"@@ -\S+ \+(\d+)", raw)
            cur = int(m.group(1)) if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            lines.append(raw[1:])
            nums.append(cur)
            cur += 1
    flush()
    return out


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple, Finding] = {}
    for f in findings:
        seen.setdefault((f.rule, f.path, f.line, f.redacted, f.commit), f)
    return list(seen.values())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("mode", choices=["tree", "history"])
    ap.add_argument("target", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--json", help="write findings (redacted) to this file")
    ap.add_argument("--deny", action="append", default=[], help="extra deny regex (repeatable)")
    ap.add_argument("--deny-config", help="TOML file whose [scan].deny lists extra deny regexes")
    a = ap.parse_args(argv)
    target = Path(a.target)
    extra = deny_rules(a.deny) + (load_deny_config(Path(a.deny_config)) if a.deny_config else ())
    findings = dedupe(scan_tree(target, extra) if a.mode == "tree" else scan_history(target, extra))
    for f in findings:
        where = f"{f.commit} " if f.commit else ""
        print(f"[{f.kind}] {f.rule}: {where}{f.path}:{f.line} {f.redacted}")
    if a.json:
        Path(a.json).write_text(json.dumps([asdict(f) for f in findings], indent=1))
    print(f"{len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
