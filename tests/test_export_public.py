"""Open-source hygiene (phase A): the secret scanner and the public export tool."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import export_public  # noqa: E402
import secret_scan  # noqa: E402

# fake credentials are assembled at runtime so this file never contains a literal that a scanner would flag
FAKE = {
    "github-token": "gh" + "p_" + "Ab3dE6gH9jK2mN5pQ8" + "sT1vW4yZ7bC0eF3hJ6",
    "aws-access-key-id": "AK" + "IA" + "Q3EXAMPLE7KEYZ4Q",
    "private-key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "telegram-bot-token": "1234567" + "89:" + "AAH" + "x9Qz2Lk8Vb4Nm7Rt" + "1Yp6Wc3Sd5Fg0Hj8",
    "sk-api-key": "s" + "k-" + "proj-" + "9fQ2xL7mV4bN8cR1tY6wZ3",
    "jwt": "ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
    "password-in-url": "postgres://app:" + "Zq8vT2mK9xLp" + "@db.internal:5432/x",
    "onepassword-ref": "op:" + "//Private/item/field",
    "gcp-api-key": "AI" + "za" + "SyD4x9Qz2Lk8Vb4Nm" + "7Rt1Yp6Wc3Sd5Fg0Hj",
    "ibm-vpc-resource-id": "r0" + "10-372bf005-2d60-40df-986f-7179098d15a0",
    "private-ipv4": "address 10." + "49.0.122 here",
    "telegram-chat-id": 'ALERT_CHAT_ID", "' + "8338" + '46354")',
    "ssh-hop-internal-host": "ssh " + "dev \"ssh max" + "1 'ls'\"",
    "internal-node-hostname": "values: [max" + "2-tracks]",
    "internal-host-path": "from (max" + "4:/mnt/archive/x)",
    "org-domain-email": "mailto:someone" + "@thebot" + ".club",
    "stripe-live-key": "sk" + "_live_" + "4eC39HqLyjWDarjt" + "T1zdp7dc",
    "huggingface-token": "hf" + "_" + "AbCdEfGhIjKlMnOpQr" + "StUvWxYz0123456789",
    "npm-token": "npm" + "_" + "AbCdEfGhIjKlMnOpQr" + "StUvWxYz0123456789",
    "config-unquoted-secret": "  db_password" + ": Zq8vT2mK9" + "xLp",
    "tailnet-hostname": "https://host.tail1234" + ".ts" + ".net/x",
    "ipv6-address": "addr 2a00:1450" + ":4001" + ":80e::200e here",
    "gcp-service-account": "svc" + "@proj-1.iam" + ".gserviceaccount.com",
    "bucket-path": "gs:" + "//acme-bucket/cnpg",
    "public-ipv4": "peer 8.8." + "4.4 here",
    "email-address": "jane.doe" + "@" + "acme-corp.com",
}
# rules that only apply to some file types
RULE_PATH = {"config-unquoted-secret": "values.yaml"}


# ---------------------------------------------------------------- scanner

@pytest.mark.parametrize("rule", sorted(FAKE))
def test_scanner_rule_fires(rule):
    line = FAKE[rule] if rule == "config-unquoted-secret" else f"x = '{FAKE[rule]}'"
    hits = secret_scan.scan_text(line + "\n", RULE_PATH.get(rule, "f.py"))
    assert rule in {h.rule for h in hits}, hits


@pytest.mark.parametrize("text,path", [
    ("addr = '198.51." + "100.7'; doc = '203.0." + "113.9'; v6 = '2001:db8:" + ":1:2'", "f.py"),
    ("loop = '127.0.0.1'; any = '0.0.0.0'; v6 = '::1'", "f.py"),
    ("pins = 'fastapi==0.162.2 certifi==2026.10.23'; ver = '2.14.1'", "f.py"),
    ("evens = xs[1::2]; tail = xs[::3]; t = '10:30:00'", "f.py"),
    ("a = 'ops@example.org'; b = 'me@x.example'; c = 'noreply@anthropic.com'; "
     "d = 'bot@users.noreply.github.com'; e = 't@example.invalid'", "f.py"),
    ("dest = f's3://{bucket}/cnpg'; uri = f'gs://{S.bucket}/k'", "f.py"),
    ("  secretName: archlab-core-secrets\n  password: ${DB_PASSWORD}\n  secret: changeme-now", "x.yaml"),
    ("  db_password" + ": Zq8vT2mK9" + "xLp", "f.py"),        # YAML rule does not apply to .py
    ("@torch.no_grad()\nnpm install -g @anthropic-ai/claude-code@2.1.322", "f.py"),
])
def test_new_rules_false_positive_controls(text, path):
    assert secret_scan.scan_text(text, path) == []


def test_public_ipv4_allow_marker():
    line = "peer = '8.8." + "4.4'"
    assert secret_scan.scan_text(line, "f.py")
    assert secret_scan.scan_text(line + "  # secret-scan: allow", "f.py") == []


def test_scanner_never_reports_the_value():
    val = FAKE["github-token"]
    (hit,) = [h for h in secret_scan.scan_text(f"t = '{val}'", "f.py") if h.rule == "github-token"]
    assert val not in repr(hit) and hit.redacted.startswith(val[:4]) and f"len={len(val)}" in hit.redacted


def test_scanner_ignores_digests_placeholders_and_allow_marker():
    text = "\n".join([
        'image = "sha256:1262abc856a428933c0477b4be87079173a0b087b7691c47fcb396b7b5775c56"',
        'dsn = "postgres://user:${PASSWORD}@db/x"',
        'token_file = "/run/secrets/core/litellm_key"',
        "ips = '10." + "42.0.0/16'  # secret-scan: allow",
        'addr = "192.0.2.9"',
    ])
    assert secret_scan.scan_text(text, "f.py") == []


def test_deny_terms_word_bounded_and_case_insensitive():
    extra = secret_scan.deny_rules([r"\bjdoe\b"])
    hits = secret_scan.scan_text("# approved by JDoe\nx = jdoesmith\n", "f.py", extra=extra)
    assert [(h.rule, h.line) for h in hits] == [("deny-term", 1)]
    assert "JDoe" not in hits[0].redacted or hits[0].redacted.endswith("(len=4)")


def test_scanner_cli_deny_config(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("# owner: jdoe\n")
    cfg = tmp_path / "c.toml"
    cfg.write_text("[scan]\ndeny = ['\\bjdoe\\b']\n")
    assert secret_scan.main(["tree", str(tmp_path / "src")]) == 0
    assert secret_scan.main(["tree", str(tmp_path / "src"), "--deny-config", str(cfg)]) == 1


def test_scanner_cli_exit_codes(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    assert secret_scan.main(["tree", str(tmp_path)]) == 0
    (tmp_path / "bad.py").write_text(f"t = '{FAKE['github-token']}'\n")
    assert secret_scan.main(["tree", str(tmp_path)]) == 1


# ---------------------------------------------------------------- export

def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    files = {
        "studio/a.py": "print('public')\n",
        "README.md": "# hi\n",
        "deploy/app/core.yaml": "kind: Deployment\n",
        "docs/RUNBOOK.md": "ops\n",
        "docs/SEALING.md": "how sealing works\n",
        "fixtures/canaries/c1/truth.json": '{"defect_class": "a"}\n',
        "fixtures/canaries/c1/harness/run.py": "pass\n",
        "fixtures/canaries/c2/truth.json": '{"defect_class": "b"}\n',
        "fixtures/canaries/c2/harness/run.py": "pass\n",
    }
    for p, t in files.items():
        (r / p).parent.mkdir(parents=True, exist_ok=True)
        (r / p).write_text(t)
    _git(r, "init", "-q")
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", "init")
    cfg = tmp_path / "public-export.toml"
    cfg.write_text('[export]\ninclude = ["**"]\nexclude = ["deploy/**", "docs/RUNBOOK.md"]\n'
                   '[export.types]\ntext_suffixes = [".py", ".md", ".json", ".yaml"]\n'
                   'text_names = ["README"]\nbinary_files = ["assets/*.png"]\n'
                   '[canaries]\nprivate = ["c2"]\n')
    return r, cfg


def test_export_include_exclude(repo, tmp_path):
    r, cfg = repo
    (r / "uncommitted.txt").write_text("never ships\n")
    out = tmp_path / "out"
    report = tmp_path / "report.txt"
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg), "--report", str(report)]) == 0
    shipped = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    assert shipped == ["README.md", "docs/SEALING.md", "fixtures/canaries/PRIVATE.json",
                       "fixtures/canaries/c1/harness/run.py", "fixtures/canaries/c1/truth.json", "studio/a.py"]
    assert json.loads((out / "fixtures/canaries/PRIVATE.json").read_text())["held_back"] == 1
    rep = report.read_text()
    assert "- deploy/app/core.yaml   [exclude deploy/**]" in rep
    assert "- fixtures/canaries/c2/truth.json   [private canary c2]" in rep
    assert "c2" not in (out / "fixtures/canaries/PRIVATE.json").read_text()


def test_export_dry_run_writes_nothing(repo, tmp_path):
    r, cfg = repo
    out = tmp_path / "out"
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg), "--dry-run"]) == 0
    assert not out.exists()


def test_export_fails_on_planted_secret_and_writes_nothing(repo, tmp_path, capsys):
    r, cfg = repo
    (r / "studio" / "leak.py").write_text(f"TOKEN = '{FAKE['github-token']}'\n")
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", "oops")
    out = tmp_path / "out"
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg)]) == 1
    assert not out.exists()
    cap = capsys.readouterr()
    assert "studio/leak.py" in cap.err and FAKE["github-token"] not in cap.out + cap.err


def test_export_fails_on_config_deny_term(repo, tmp_path):
    r, cfg = repo
    cfg.write_text(cfg.read_text() + "[scan]\ndeny = ['\\bjdoe\\b']\n")
    assert export_public.main([str(tmp_path / "ok"), "--repo", str(r), "--config", str(cfg)]) == 0
    (r / "studio" / "a.py").write_text("# approved by jdoe\n")
    _git(r, "commit", "-q", "-am", "name")
    out = tmp_path / "out"
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg)]) == 1
    assert not out.exists()


@pytest.mark.parametrize("rule", ["internal-node-hostname", "internal-host-path", "org-domain-email"])
def test_export_fails_on_internal_names(repo, tmp_path, rule):
    r, cfg = repo
    (r / "studio" / "a.py").write_text(f"x = '{FAKE[rule]}'\n")
    _git(r, "commit", "-q", "-am", rule)
    assert export_public.main([str(tmp_path / "out"), "--repo", str(r), "--config", str(cfg)]) == 1


def test_working_tree_public_files_pass_repo_deny_rules():
    """Regression guard: the files that would ship (per the repo's own config) carry no denied term, as they
    are in the working tree now (not only at HEAD)."""
    root = Path(__file__).resolve().parent.parent
    cfg_path = root / "public-export.toml"
    if not cfg_path.exists():
        pytest.skip("public-export.toml lives in the private ops repo")
    cfg = export_public.load_config(cfg_path)
    extra = secret_scan.load_deny_config(cfg_path)
    assert extra, "the private config must carry deny terms"
    tracked = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True,
                             check=True).stdout.decode().split("\0")
    priv = set(cfg["private_canaries"])
    ship = [p for p in tracked if p and (root / p).is_file()
            and any(rx.match(p) for rx in cfg["include"]) and not any(rx.match(p) for _, rx in cfg["exclude"])
            and not (p.startswith("fixtures/canaries/") and p.split("/")[2] in priv)]
    findings = secret_scan.scan_files([(p, (root / p).read_bytes()) for p in ship], extra)
    assert findings == [], [f"{f.rule} {f.path}:{f.line}" for f in findings]


def test_export_secret_in_excluded_file_is_fine(repo, tmp_path):
    r, cfg = repo
    (r / "deploy" / "secret.env").write_text(f"TOKEN={FAKE['github-token']}\n")
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", "ops only")
    assert export_public.main([str(tmp_path / "out"), "--repo", str(r), "--config", str(cfg)]) == 0


def test_export_refuses_non_empty_out(repo, tmp_path):
    r, cfg = repo
    out = tmp_path / "out"
    out.mkdir()
    (out / "x").write_text("x")
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg)]) == 2


def test_export_refuses_empty_include(repo, tmp_path):
    r, _ = repo
    cfg = tmp_path / "empty.toml"
    cfg.write_text("[export]\ninclude = []\n")
    with pytest.raises(SystemExit):
        export_public.main([str(tmp_path / "out"), "--repo", str(r), "--config", str(cfg)])


def _commit_file(r: Path, rel: str, data: bytes) -> None:
    (r / rel).parent.mkdir(parents=True, exist_ok=True)
    (r / rel).write_bytes(data)
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", rel)


@pytest.mark.parametrize("rel,data", [
    ("studio/blob.bin", b"\x00\x01binary"),                     # type not on the allow-list
    ("studio/notes.xyz", b"plain text, unknown type"),          # text, but type not allowed either
    ("studio/sneaky.py", b"x = 1\x00\x00"),                     # allowed text type with binary content
    ("studio/latin.md", "caf\xe9".encode("latin-1")),           # allowed text type, not UTF-8
    ("other/logo.png", b"\x89PNG\r\n\x1a\n\x00"),              # png outside the explicit binary pattern
])
def test_export_fails_on_disallowed_file_type(repo, tmp_path, capsys, rel, data):
    r, cfg = repo
    _commit_file(r, rel, data)
    out = tmp_path / "out"
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg)]) == 1
    assert not out.exists() and rel in capsys.readouterr().err


def test_export_ships_explicit_binary_unscanned_and_reports_it(repo, tmp_path):
    r, cfg = repo
    _commit_file(r, "assets/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00")
    _commit_file(r, "README", b"plain\n")
    out, rep = tmp_path / "out", tmp_path / "rep.txt"
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg), "--report", str(rep)]) == 0
    assert (out / "assets/logo.png").read_bytes().startswith(b"\x89PNG") and (out / "README").exists()
    assert "+ assets/logo.png   (binary, allow-listed, not scanned)" in rep.read_text()


def test_export_config_without_types_is_refused(repo, tmp_path):
    r, _ = repo
    cfg = tmp_path / "notypes.toml"
    cfg.write_text('[export]\ninclude = ["**"]\n')
    with pytest.raises(SystemExit):
        export_public.main([str(tmp_path / "out"), "--repo", str(r), "--config", str(cfg)])


def test_release_requires_gitleaks(repo, tmp_path, monkeypatch):
    r, cfg = repo
    monkeypatch.delenv("ARCHLAB_GITLEAKS", raising=False)
    monkeypatch.setattr(export_public.shutil, "which", lambda name: None)
    out = tmp_path / "out"
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg), "--release"]) == 2
    assert not out.exists()
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg), "--release",
                               "--gitleaks", str(tmp_path / "missing.exe")]) == 2
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg), "--release", "--dry-run"]) == 2
    assert not out.exists()


@pytest.mark.parametrize("rc,expect", [(0, 0), (1, 1)])
def test_release_runs_gitleaks_and_honours_its_verdict(repo, tmp_path, monkeypatch, rc, expect):
    r, cfg = repo
    fake = tmp_path / "gitleaks.exe"
    fake.write_bytes(b"")
    calls = []
    monkeypatch.setattr(export_public, "run_gitleaks", lambda b, o: calls.append((b, o)) or rc)
    out = tmp_path / "out"
    assert export_public.main([str(out), "--repo", str(r), "--config", str(cfg), "--release",
                               "--gitleaks", str(fake)]) == expect
    assert calls == [(str(fake), out)]
    assert (out / "EXPORT-FAILED").exists() == bool(rc)


def test_glob_semantics():
    rx = export_public.glob_to_regex
    assert rx("deploy/**").match("deploy/app/core.yaml")
    assert rx("docs/ARCH-REVIEW-*.md").match("docs/ARCH-REVIEW-2-2026-11-11.md")
    assert not rx("docs/*.md").match("docs/sub/x.md")
    assert rx("**/*.py").match("a.py") and rx("**/*.py").match("x/y/a.py")


def test_repo_export_config_keeps_private_paths_out():
    root = Path(__file__).resolve().parent.parent
    cfg_path = root / "public-export.toml"
    if not cfg_path.exists():
        pytest.skip("public-export.toml lives in the private ops repo")
    cfg = export_public.load_config(cfg_path)
    excluded = lambda p: any(rx.match(p) for _, rx in cfg["exclude"])  # noqa: E731
    for p in ("deploy/app/core.yaml", "docs/RUNBOOK.md", "docs/ARCH-REVIEW-2026-11-11.md",
              "tools/build-images-local.sh", "public-export.toml"):
        assert excluded(p), p
    for p in ("studio/config.py", "sealkit/schema.py", "tools/verify.py", "LICENSE", "README.md"):
        assert not excluded(p), p
    assert 2 <= len(cfg["private_canaries"]) <= 3
def test_ssh_hop_rule_matches_and_is_not_redos():
    import time
    rule = next(r for r in secret_scan.RULES if r.name == "ssh-hop-internal-host")
    m1, m3 = "ma" + "x1", "mi" + "ni3"  # assembled at runtime so the repo's own scan stays clean
    for line in (f"ssh -i key -o BatchMode=yes {m1} uptime", "ssh " + "de" + "v 'ls'", f"ssh -t user@{m3}"):
        assert rule.pattern.search(line), line
    assert not rule.pattern.search("ssh example.org")
    t = time.monotonic()
    rule.pattern.search("ssh " + "-! " * 5000 + "x")
    assert time.monotonic() - t < 0.5


def test_public_key_pem_and_section_numbers_are_not_findings_but_private_keys_are():
    body = "MFkwEwYHKoZIzj0CAQYI" + "KoZIzj0DAQcDQgAEUird" + "yLJH6yfgdRPiZAevJyVg"  # split: the repo self-scan
    pub = '"public_key_pem": "-----BEGIN PUBLIC KEY-----\\n' + body + '\\n-----END PUBLIC KEY-----\\n"'
    assert not secret_scan.scan_text(pub, "x.json")
    assert not secret_scan.scan_text('"""RFC 9162 section 2.1.3.2."""', "x.py")
    assert secret_scan.scan_text("host = '" + "8.8." + "4.4'", "x.py")  # a real public address still fires
    priv = "-----BEGIN " + "PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg"
    assert secret_scan.scan_text(priv, "k.pem")


def test_certificate_blocks_are_skipped_but_private_keys_after_them_fire():
    cert = "-----BEGIN CERTIFICATE-----\nMIIFkDCCA3igAwIBAgIQBZsbV56OITLiOQe9p3d1XDANBgkqhkiG9w0BAQwFADBikey\n-----END CERTIFICATE-----\n"
    assert not secret_scan.scan_text(cert, "roots.pem")
    after = cert + "-----BEGIN " + "PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n"
    assert secret_scan.scan_text(after, "roots.pem")



def test_unterminated_or_mixed_certificate_block_does_not_disable_scanning():
    leak = 'password = "' + "hunter2-" + 'Zq8xLw3"\naws = "' + "AKIA" + 'IOSFODNN7EXAMPLQ"\n'
    assert secret_scan.scan_text("-----BEGIN CERTIFICATE-----\n" + leak, "x.pem")       # no END: still scanned
    assert secret_scan.scan_text("-----BEGIN CERTIFICATE-----\nMIIB\n" + leak + "-----END CERTIFICATE-----\n", "x.pem")


def test_secret_on_a_line_with_an_inline_public_key_still_fires():
    line = ('{"public_key_pem": "-----BEGIN PUBLIC KEY-----\\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\\n'
            '-----END PUBLIC KEY-----\\n", "api_secret": "' + "Zm9vYmFyYmF6cXV4" + "cXV1eDEyMzQ1" + 'Njc4OTBhYmNkZWZnaGlq"}')
    assert secret_scan.scan_text(line, "x.json")
