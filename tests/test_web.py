"""Offline tests for the web tier (architecture review 2026-11-11: H9, M1, L2, H6/M6/M7 display, C1.4).
No database: db.q / db.q1 are replaced by a small SQL-substring router."""
import hashlib
import re
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from studio import auth, db, family, integrity, site, web

OWNER = {"id": 1, "email": "owner@example.org", "role": "owner", "pw_hash": "x", "totp_secret": None}
SESSION = "sess-token-1"


class FakeDB:
    """Routes SQL by substring. handlers: list of (substring, rows or callable(sql, args) -> rows)."""

    def __init__(self, monkeypatch):
        self.handlers: list = []
        self.calls: list = []
        monkeypatch.setattr(db, "q", self.q)
        monkeypatch.setattr(db, "q1", lambda sql, *a: (self.q(sql, *a) or [None])[0])
        monkeypatch.setattr(db, "event", lambda *a, **k: self.calls.append(("event", a, k)))

    def on(self, needle, rows):
        self.handlers.insert(0, (needle, rows))

    def q(self, sql, *args):
        self.calls.append((sql, args))
        for needle, rows in self.handlers:
            if needle in sql:
                return rows(sql, args) if callable(rows) else rows
        return []


@pytest.fixture
def fdb(monkeypatch):
    monkeypatch.delenv("ARCHLAB_CSRF_KEY", raising=False)
    monkeypatch.delenv("ARCHLAB_CSRF_KEY_FILE", raising=False)
    f = FakeDB(monkeypatch)
    monkeypatch.setattr(auth, "user_for", lambda tok: dict(OWNER) if tok == SESSION else None)
    return f


@pytest.fixture
def client(fdb):
    c = TestClient(web.app)
    c.cookies.set(auth.COOKIE, SESSION)
    return c


def csrf():
    return auth.csrf_token(SESSION)


# --- H9: Markdown sanitizer ------------------------------------------------------------------------------

def test_markdown_strips_script_onerror_and_javascript_links():
    src = ("# Title\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(2)>\n\n"
           "[bad](javascript:alert(3)) [bad2](JaVaScRiPt:alert(4)) [ok](https://example.org) [mail](mailto:a@b.example)\n\n"
           '<a href="javascript:alert(5)">raw</a> <div onmouseover="alert(6)">x</div>\n\n'
           "| a | b |\n|---|---|\n| 1 | 2 |\n\n```\n<script>in code</script>\n```\n")
    out = site.render_md(src)
    assert "<script" not in out and "<img" not in out and "<div" not in out
    assert not re.search(r'<a\b[^>]*href="\s*javascript', out, re.I)  # (escaped source text may still mention it)
    assert '&lt;a href="javascript:alert(5)"&gt;' in out  # raw HTML is shown as text, never passed through
    assert not re.search(r"<[^>]+\son\w+=", out)  # no event-handler attribute on any element
    assert 'href="https://example.org" rel="noopener noreferrer"' in out
    assert 'href="mailto:a@b.example"' in out
    assert "<table>" in out and "<h1>Title</h1>" in out
    assert "&lt;script&gt;in code&lt;/script&gt;" in out  # code is shown, escaped


def test_sanitize_html_allowlist_drops_attributes_and_tags():
    out = site.sanitize_html('<p style="x" class="c" onclick="a()">t</p><iframe src="https://e"></iframe>'
                             '<a href="https://e" target="_blank" onclick="x">l</a><svg onload="x"></svg>')
    assert out == '<p>t</p><a href="https://e" rel="noopener noreferrer">l</a>'


# --- H9: CSP with per-request nonce ----------------------------------------------------------------------

def _nonce(resp):
    m = re.search(r"script-src 'nonce-([^']+)'", resp.headers["content-security-policy"])
    return m.group(1)


def test_csp_header_and_nonce_match(fdb):
    c = TestClient(web.app)
    r1, r2 = c.get("/login"), c.get("/login")
    pol = r1.headers["content-security-policy"]
    for part in ("default-src 'none'", "img-src 'self' data:", "form-action 'self'", "frame-ancestors 'none'",
                 "base-uri 'none'"):
        assert part in pol
    n = _nonce(r1)
    assert f"style-src 'nonce-{n}'" in pol
    assert f'<style nonce="{n}">' in r1.text
    assert _nonce(r2) != n  # fresh per request
    assert ' style="' not in r1.text  # inline style attributes would be blocked by the CSP


def _project(**kw):
    p = {"id": "p1", "title": "T", "hypothesis": "H", "visibility": "public", "mode": "normal", "status": "running",
         "stage": "RUN", "verdict": None, "owner_id": 1, "gpu_budget_usd": 100}
    p.update(kw)
    return p


def _project_page_db(fdb, monkeypatch, project, arts=None, final=None, resolved=False):
    fdb.on("FROM studio.projects WHERE id", [project])
    fdb.on("FROM studio.events", [])
    fdb.on("FROM studio.artefacts", arts or [])
    fdb.on("FROM studio.seals", [])
    fdb.on("FROM studio.posts", [])
    fdb.on("FROM studio.resolutions", [{"x": 1}] if resolved else [])
    monkeypatch.setattr(db, "project_spend", lambda *a: 0.0)
    monkeypatch.setattr(integrity, "final_record", lambda pid: final)


def test_reload_script_carries_nonce(client, fdb, monkeypatch):
    _project_page_db(fdb, monkeypatch, _project())
    r = client.get("/p/p1")
    assert r.status_code == 200
    n = _nonce(r)
    assert f'<script nonce="{n}">{web.RELOAD_JS}</script>' in r.text
    assert len(re.findall(r"<script", r.text)) == 1


def test_report_is_sanitized_on_project_page(client, fdb, monkeypatch):
    _project_page_db(fdb, monkeypatch, _project(status="done"),
                     arts=[{"name": "REPORT.md", "sha256": "a" * 64, "bytes": 10}])
    monkeypatch.setattr(web.objstore, "load_artefact",
                        lambda pid, name: b"ok <script>steal()</script> <img src=x onerror=alert(1)>")
    r = client.get("/p/p1")
    assert "<script>steal" not in r.text and "<img" not in r.text and "<script" not in r.text


def test_project_page_shows_contested_qualifier_and_resolve_form(client, fdb, monkeypatch):
    _project_page_db(fdb, monkeypatch, _project(status="done", verdict="SUPPORTED"),
                     final={"verdict": "SUPPORTED", "mechanical_verdict": "SUPPORTED", "qualifier": "CONTESTED",
                            "family_id": "f-p1"})
    r = client.get("/p/p1")
    assert 'class="chip CONTESTED"' in r.text and 'action="/p/p1/resolve"' in r.text


def test_gate_card_shows_plan_review_and_family_check_escaped(client, fdb, monkeypatch):
    arts = [{"name": n, "sha256": "a" * 64, "bytes": 1} for n in ("plan.json", "plan-review.json", "family-check.json")]
    _project_page_db(fdb, monkeypatch, _project(status="waiting_gate", stage="GATE"), arts=arts)
    blobs = {
        "plan.json": b'{"summary": "s", "predictions": [], "estimate": {}}',
        "plan-review.json": b'{"overall": "weak <b>gate</b>", "findings": [{"severity": "high", "title": "max agg",'
                            b' "explanation": "<script>x()</script>"}]}',
        "family-check.json": b'{"possible_duplicates": [{"id": "p0", "title": "older", "reason": "same claim"}]}',
    }
    monkeypatch.setattr(web.objstore, "load_artefact", lambda pid, name: blobs.get(name))
    r = client.get("/p/p1")
    assert "Plan review" in r.text and "weak &lt;b&gt;gate&lt;/b&gt;" in r.text
    assert "&lt;script&gt;x()&lt;/script&gt;" in r.text and "<script>x()" not in r.text
    assert "Family check" in r.text and 'href="/p/p0"' in r.text and "same claim" in r.text


# --- H9: CSRF bound to the session -----------------------------------------------------------------------

def test_csrf_hmac_bound_to_session(monkeypatch):
    monkeypatch.delenv("ARCHLAB_CSRF_KEY", raising=False)
    monkeypatch.delenv("ARCHLAB_CSRF_KEY_FILE", raising=False)
    t = auth.csrf_token("s1")
    key = hashlib.sha256(b"s1").digest()
    import hmac as _h
    assert t == _h.new(key, hashlib.sha256(b"s1").hexdigest().encode(), hashlib.sha256).hexdigest()
    assert auth.csrf_verify("s1", t)
    assert not auth.csrf_verify("s2", t)
    assert not auth.csrf_verify("s1", t[:-1] + ("0" if t[-1] != "0" else "1"))
    assert not auth.csrf_verify("s1", "") and not auth.csrf_verify(None, t)
    monkeypatch.setenv("ARCHLAB_CSRF_KEY", "server-key")
    t2 = auth.csrf_token("s1")
    assert t2 != t and auth.csrf_verify("s1", t2) and not auth.csrf_verify("s1", t)


def test_logout_is_post_with_csrf(client, fdb):
    seen = []
    fdb.on("DELETE FROM studio.sessions WHERE token_hash", lambda s, a: seen.append(a) or [])
    r = client.get("/logout", follow_redirects=False)
    assert r.status_code == 200 and 'action="/logout"' in r.text and 'action="/logout-all"' in r.text
    assert not seen  # GET does not sign out
    assert client.post("/logout", data={"csrf": "wrong"}, follow_redirects=False).status_code == 403
    r = client.post("/logout", data={"csrf": csrf()}, follow_redirects=False)
    assert r.status_code == 303 and seen == [(hashlib.sha256(SESSION.encode()).hexdigest(),)]


def test_logout_all_revokes_user_sessions(client, fdb):
    fdb.on("DELETE FROM studio.sessions WHERE user_id", [{"token_hash": "a"}, {"token_hash": "b"}])
    r = client.post("/logout-all", data={"csrf": csrf()}, follow_redirects=False)
    assert r.status_code == 303
    assert any("DELETE FROM studio.sessions WHERE user_id" in c[0] and c[1] == (1,) for c in fdb.calls if isinstance(c[0], str))


def test_no_readable_csrf_cookie_and_session_cookie_httponly(fdb, monkeypatch):
    c = TestClient(web.app)
    c.get("/login")
    monkeypatch.setattr(auth, "login_step", lambda e, p, ip: ("ok", "newsession"))
    r = c.post("/login", data={"email": "a@b.c", "password": "pw", "lcsrf": c.cookies.get(auth.PRELOGIN_COOKIE)},
               follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    cookies = r.headers.get_list("set-cookie")
    sess = [x for x in cookies if x.startswith(auth.COOKIE + "=")]
    assert sess and "HttpOnly" in sess[0] and "SameSite=strict" in sess[0]
    assert not any(x.startswith("archlab_csrf=") and "Max-Age=0" not in x and 'archlab_csrf=""' not in x for x in cookies)


# --- login CSRF (pre-login double submit) ----------------------------------------------------------------

def test_login_requires_prelogin_double_submit(fdb, monkeypatch):
    called = []
    monkeypatch.setattr(auth, "login_step", lambda *a: called.append(a) or ("ok", "x"))
    c = TestClient(web.app)
    r = c.post("/login", data={"email": "a@b.c", "password": "pw", "lcsrf": "forged"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?err=1" and not called
    page = c.get("/login")
    ck = [x for x in page.headers.get_list("set-cookie") if x.startswith(auth.PRELOGIN_COOKIE + "=")][0]
    assert "HttpOnly" in ck and "SameSite=strict" in ck and "Max-Age=600" in ck
    tok = c.cookies.get(auth.PRELOGIN_COOKIE)
    assert f'name="lcsrf" value="{tok}"' in page.text
    r = c.post("/login", data={"email": "a@b.c", "password": "pw", "lcsrf": tok + "x"}, follow_redirects=False)
    assert r.headers["location"] == "/login?err=1" and not called
    r = c.post("/login", data={"email": "a@b.c", "password": "pw", "lcsrf": tok}, follow_redirects=False)
    assert r.headers["location"] == "/" and called


def test_login_asks_for_totp_when_enrolled(fdb, monkeypatch):
    monkeypatch.setattr(auth, "login_step", lambda *a: ("mfa", "challenge-1"))
    got = []
    monkeypatch.setattr(auth, "login_totp", lambda ch, code, ip: got.append((ch, code)) or "sess-new")
    c = TestClient(web.app)
    c.get("/login")
    r = c.post("/login", data={"email": "a@b.c", "password": "pw", "lcsrf": c.cookies.get(auth.PRELOGIN_COOKIE)},
               follow_redirects=False)
    assert r.status_code == 200 and 'action="/login/totp"' in r.text and "challenge-1" not in r.text
    r = c.post("/login/totp", data={"code": "123456", "lcsrf": c.cookies.get(auth.PRELOGIN_COOKIE)},
               follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/" and got == [("challenge-1", "123456")]


# --- M1: TOTP (RFC 6238 appendix B, SHA1, 8 digits) ------------------------------------------------------

RFC_KEY = b"12345678901234567890"


@pytest.mark.parametrize("t,code", [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                                    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")])
def test_totp_rfc6238_vectors(t, code):
    assert auth.hotp(RFC_KEY, t // 30, digits=8) == code


def test_totp_six_digits_window_and_base32():
    import base64
    sec = base64.b32encode(RFC_KEY).decode()
    assert auth.totp(sec, at=59) == "287082"  # 6-digit truncation of the vector
    now = 1111111111
    step = now // 30
    assert auth.totp_match(sec, auth.totp(sec, at=now), at=now) == step
    assert auth.totp_match(sec, auth.totp(sec, at=now - 30), at=now) == step - 1
    assert auth.totp_match(sec, auth.totp(sec, at=now + 30), at=now) == step + 1
    assert auth.totp_match(sec, auth.totp(sec, at=now - 90), at=now) is None
    assert auth.totp_match(sec, "abcdef", at=now) is None and auth.totp_match(sec, "", at=now) is None
    s = auth.new_totp_secret()
    assert len(s) == 32 and re.fullmatch(r"[A-Z2-7]+", s)
    uri = auth.otpauth_uri("o@example.org", s)
    assert uri.startswith("otpauth://totp/ArchLab%20Studio:o%40example.org?secret=" + s)


def test_totp_step_is_single_use(fdb, monkeypatch):
    import base64
    sec = base64.b32encode(RFC_KEY).decode()
    row = {"token_hash": "h", "tries": 0, "id": 1, "email": "o@x.example", "totp_secret": sec}
    fdb.on("FROM studio.mfa_challenges c JOIN", [row])
    fdb.on("SELECT count(*) FILTER", [{"pair": 0, "ipn": 0}])
    last = {"step": None}

    def upd(sql, args):
        step = args[0]
        if last["step"] is None or last["step"] < step:
            last["step"] = step
            return [{"id": 1}]
        return []
    fdb.on("UPDATE studio.users SET totp_last_step", upd)
    monkeypatch.setattr(auth, "_new_session", lambda u, **k: "session!")
    code = auth.totp(sec)
    assert auth.login_totp("challenge", code, "203.0.113.4") == "session!"
    assert auth.login_totp("challenge", code, "203.0.113.4") is None  # replay of the same code


# --- M1: throttling --------------------------------------------------------------------------------------

def test_throttle_decision_pairs_and_ip():
    assert not auth.throttle_decision(7, 29)
    assert auth.throttle_decision(8, 0)
    assert auth.throttle_decision(0, 30)


def test_throttle_query_is_pair_and_ip_not_email_only(fdb):
    fdb.on("SELECT count(*) FILTER", lambda s, a: [{"pair": 0, "ipn": 3}])
    assert not auth.throttled("owner@x.example", "198.51.100.9")
    sql, args = [c for c in fdb.calls if isinstance(c[0], str) and "FILTER" in c[0]][-1]
    assert "email=%s AND ip=%s" in sql and "(email=%s OR ip=%s)" not in sql
    assert args == ("owner@x.example", "198.51.100.9", "198.51.100.9")


def test_stranger_cannot_lock_out_owner(fdb):
    """Failures from the attacker's ip never count against the owner's (email, ip) pair or ip."""
    attempts = [{"email": "owner@x.example", "ip": "198.51.100.6", "ok": False}] * 50

    def count(sql, args):
        email, ip, ip2 = args
        return [{"pair": sum(a["email"] == email and a["ip"] == ip for a in attempts),
                 "ipn": sum(a["ip"] == ip2 for a in attempts)}]
    fdb.on("SELECT count(*) FILTER", count)
    assert auth.throttled("owner@x.example", "198.51.100.6")
    assert not auth.throttled("owner@x.example", "203.0.113.1")


def test_unknown_email_runs_dummy_scrypt(fdb, monkeypatch):
    fdb.on("SELECT count(*) FILTER", [{"pair": 0, "ipn": 0}])
    fdb.on("FROM studio.users WHERE email", [])
    ran = []
    monkeypatch.setattr(auth, "check_pw", lambda pw, stored: ran.append(stored) or False)
    assert auth.login_step("nobody@x.example", "pw", "203.0.113.1") == ("fail", None)
    assert ran == [auth._DUMMY_HASH]
    _, salt, h = auth._DUMMY_HASH.split("$")
    assert len(bytes.fromhex(salt)) == 16 and len(bytes.fromhex(h)) == 64


def test_ensure_owner_revokes_sessions(fdb):
    fdb.on("SELECT id FROM studio.users", [{"id": 7}])
    fdb.on("DELETE FROM studio.sessions WHERE user_id", [{"token_hash": "a"}])
    import studio.auth as a
    orig = a.hash_pw
    a.hash_pw = lambda pw: "scrypt$00$00"
    try:
        auth.ensure_owner("Owner@x.example", "p" * 16)
    finally:
        a.hash_pw = orig
    assert any(isinstance(c[0], str) and "DELETE FROM studio.sessions WHERE user_id" in c[0] and c[1] == (7,)
               for c in fdb.calls)


# --- M1: scoped API tokens -------------------------------------------------------------------------------

def test_scope_rules():
    assert auth.scope_allows("read", "read") and auth.scope_allows("operate", "read")
    assert auth.scope_allows("operate", "operate") and not auth.scope_allows("read", "operate")
    assert not auth.scope_allows("read", "session") and not auth.scope_allows("operate", "session")


def _bearer_db(fdb, scope):
    user = {**OWNER, "_scope": scope}
    fdb.on("FROM studio.api_tokens t JOIN", lambda s, a: [user] if a == (hashlib.sha256(b"alt_good").hexdigest(),) else [])


def _gate_db(fdb, monkeypatch, gpu_max=0, rnd=2, rec=None, claim=True):
    """A project waiting at the gate on design round `rnd`, with that round's plan (and recommendation)."""
    import json as _j
    fdb.on("FROM studio.projects WHERE id", [_project(status="waiting_gate", stage="GATE")])
    blobs = {f"design/plan-r{rnd}.json": _j.dumps({"summary": "S", "predictions": [], "compute": {"kind": "gpu" if gpu_max else "cpu"},
                                                   "estimate": {"gpu_usd": gpu_max, "gpu_usd_max": gpu_max}}).encode()}
    if rec is not None:
        blobs[f"design/recommendation-r{rnd}.json"] = _j.dumps(rec).encode()
    fdb.on("FROM studio.artefacts", [{"name": n, "sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)}
                                     for n, b in blobs.items()])
    monkeypatch.setattr(web.objstore, "load_artefact", lambda pid, name: blobs.get(name))
    claims = []
    fdb.on("SET status='running', updated_at=now() WHERE id=%s AND status='waiting_gate'",
           lambda s, a: claims.append(a) or ([{"id": "p1"}] if claim and len(claims) == 1 else []))
    return blobs, claims


def test_bearer_scopes_enforced_per_route(fdb, monkeypatch):
    c = TestClient(web.app)
    H = {"Authorization": "Bearer alt_good"}
    _bearer_db(fdb, "read")
    fdb.on("FROM studio.projects WHERE id", [_project(status="waiting_gate")])
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    monkeypatch.setattr(db, "set_project", lambda *a, **k: None)
    # read token: may not gate, create, publish or sign out
    assert c.post("/p/p1/gate", data={"decision": "approve"}, headers=H).status_code == 403
    assert c.post("/projects", data={"hypothesis": "x" * 30}, headers=H).status_code == 403
    assert c.post("/posts/p1/approve", headers=H).status_code == 403
    # operate token: may gate a $0 design without a CSRF token (no cookie => not forgeable cross-site)
    fdb.handlers.clear()
    _bearer_db(fdb, "operate")
    _gate_db(fdb, monkeypatch)
    r = c.post("/p/p1/gate", data={"decision": "approve"}, headers=H, follow_redirects=False)
    assert r.status_code == 303 and sent and sent[0][2] == f"user:{OWNER['email']}"
    # ...but still not publish / retract / resolve / logout-all
    for path in ("/posts/p1/approve", "/posts/p1/retract", "/p/p1/resolve", "/logout-all"):
        assert c.post(path, data={"reason": "r" * 30, "note": "n" * 30}, headers=H).status_code == 403, path
    # a bad token is a 401, not a redirect to the login page
    assert c.get("/", headers={"Authorization": "Bearer alt_bad"}, follow_redirects=False).status_code == 401


def test_bearer_ignores_session_cookie(client, fdb):
    """A request with a bad bearer token is not rescued by a valid session cookie."""
    assert client.get("/", headers={"Authorization": "Bearer nope"}, follow_redirects=False).status_code == 401


def test_session_post_without_csrf_rejected(client, fdb, monkeypatch):
    fdb.on("FROM studio.projects WHERE id", [_project(status="waiting_gate")])
    assert client.post("/p/p1/gate", data={"decision": "approve"}).status_code == 403
    assert client.post("/p/p1/gate", data={"decision": "approve", "csrf": auth.csrf_token("other")}).status_code == 403


# --- L2: /posts filtered by per-project authorization ----------------------------------------------------

def test_posts_list_filtered_by_can(fdb, monkeypatch):
    member = {"id": 2, "email": "m@x.example", "role": "member", "pw_hash": "x"}
    monkeypatch.setattr(auth, "user_for", lambda tok: dict(member) if tok == "m" else None)
    fdb.on("FROM studio.posts po JOIN", [
        {"project_id": "pa", "owner_id": 1, "status": "draft", "title": "Visible", "summary": "s", "verdict": None},
        {"project_id": "pb", "owner_id": 1, "status": "draft", "title": "Hidden", "summary": "s", "verdict": None}])
    fdb.on("FROM studio.project_members", lambda s, a: [{"role": "viewer"}] if a == ("pa", 2) else [])
    monkeypatch.setattr(integrity, "final_record", lambda pid: None)
    c = TestClient(web.app)
    c.cookies.set(auth.COOKIE, "m")
    r = c.get("/posts")
    assert "Visible" in r.text and "Hidden" not in r.text and "/approve" not in r.text


# --- M6 / C1.4: publication gate, reveal, retract --------------------------------------------------------

def _publish_db(fdb, monkeypatch, final, resolved=False, status="draft"):
    order = []
    fdb.on("SELECT status FROM studio.posts", [{"status": status}])
    fdb.on("FROM studio.resolutions", [{"x": 1}] if resolved else [])
    fdb.on("UPDATE studio.posts", lambda s, a: order.append(("update", s)) or [])
    fdb.on("FROM studio.projects WHERE id", [_project(status="done")])
    monkeypatch.setattr(integrity, "final_record", lambda pid: final)
    monkeypatch.setattr(integrity, "reveal_project", lambda pid, **k: order.append("reveal") or "sha-reveal")
    monkeypatch.setattr(integrity, "retract", lambda pid, reason, actor: order.append(("retract", actor)) or "sha-retract")
    monkeypatch.setattr(integrity, "record_resolution",
                        lambda pid, note, actor: order.append(("resolve", note, actor)) or "sha-res")
    monkeypatch.setattr(site, "publish_all", lambda: order.append("publish") or "https://x.pages.dev")
    return order


CONTESTED = {"verdict": "SUPPORTED", "mechanical_verdict": "SUPPORTED", "qualifier": "CONTESTED", "family_id": "f"}
CLEAN = {**CONTESTED, "qualifier": None}


def test_approve_refuses_contested_without_resolution(client, fdb, monkeypatch):
    order = _publish_db(fdb, monkeypatch, CONTESTED)
    r = client.post("/posts/p1/approve", data={"csrf": csrf()}, follow_redirects=False)
    assert r.status_code == 409 and order == []


def test_approve_refuses_without_final_record(client, fdb, monkeypatch):
    order = _publish_db(fdb, monkeypatch, None)
    assert client.post("/posts/p1/approve", data={"csrf": csrf()}).status_code == 409 and order == []


def test_approve_reveals_before_publish_and_audits_sha(client, fdb, monkeypatch):
    order = _publish_db(fdb, monkeypatch, CONTESTED, resolved=True)
    r = client.post("/posts/p1/approve", data={"csrf": csrf()}, follow_redirects=False)
    assert r.status_code == 303
    assert order[0] == "reveal" and order[-1] == "publish" and order.index("reveal") < order.index("publish")
    ev = [c for c in fdb.calls if c[0] == "event"]
    assert any(k.get("data") == {"ledger_sha": "sha-reveal"} for _, a, k in ev)


def test_approve_maps_reveal_integrity_error_to_409(client, fdb, monkeypatch):
    order = _publish_db(fdb, monkeypatch, CLEAN)
    def boom(pid, **k):
        raise integrity.IntegrityError("p1: visibility is not known to be public")
    monkeypatch.setattr(integrity, "reveal_project", boom)
    r = client.post("/posts/p1/approve", data={"csrf": csrf()})
    assert r.status_code == 409
    assert "salt" not in r.text.lower()
    assert "visibility is not known to be public" in r.text
    assert order == []


def test_approve_requires_owner_session_csrf(client, fdb, monkeypatch):
    order = _publish_db(fdb, monkeypatch, CLEAN)
    assert client.post("/posts/p1/approve", data={"csrf": "x"}).status_code == 403 and order == []


def test_resolve_note_length_and_ledger(client, fdb, monkeypatch):
    order = _publish_db(fdb, monkeypatch, CONTESTED)
    assert client.post("/p/p1/resolve", data={"csrf": csrf(), "note": "too short"}).status_code == 400
    r = client.post("/p/p1/resolve", data={"csrf": csrf(), "note": "Reviewer B misread the provenance log."},
                    follow_redirects=False)
    assert r.status_code == 303 and order == [("resolve", "Reviewer B misread the provenance log.",
                                               f"user:{OWNER['email']}")]


def test_retract_sets_status_and_republishes(client, fdb, monkeypatch):
    order = _publish_db(fdb, monkeypatch, CLEAN, status="published")
    r = client.post("/posts/p1/retract", data={"csrf": csrf(), "reason": "Decision script defect found later."},
                    follow_redirects=False)
    assert r.status_code == 303
    assert order[0] == ("retract", f"user:{OWNER['email']}") and order[-1] == "publish"
    assert any(isinstance(o, tuple) and o[0] == "update" and "status='retracted'" in o[1] for o in order)


def test_migration_widens_post_status():
    sql = (web.db.MIGRATIONS / "006_web.sql").read_text()
    assert "'retracted'" in sql and "totp_secret" in sql and "studio.api_tokens" in sql


# --- C1 / H6: public site --------------------------------------------------------------------------------

def test_tally_line():
    rows = [{"v": "SUPPORTED", "n": 3}, {"v": "REFUTED", "n": 5}, {"v": "INCONCLUSIVE", "n": 1}, {"v": None, "n": 1}]
    assert site.tally_line(rows) == "10 projects pre-registered: 3 supported, 5 refuted, 2 other"
    assert site.tally_line([]) == "0 projects pre-registered: 0 supported, 0 refuted, 0 other"


def test_site_build_uses_final_record_and_skips_missing(fdb, monkeypatch):
    now = datetime(2026, 11, 11, tzinfo=timezone.utc)
    fdb.on("FROM studio.posts po JOIN", [
        {"pid": "pa", "title": "A", "summary": "sa", "body_md": "body <script>x()</script>", "published_at": now},
        {"pid": "pb", "title": "B", "summary": "sb", "body_md": "b", "published_at": now}])
    fdb.on("FROM studio.seals WHERE project_id", [])
    fdb.on("WHERE stage='final' GROUP BY 1", [{"v": "REFUTED", "n": 4}, {"v": "SUPPORTED", "n": 2}])
    monkeypatch.setattr(integrity, "final_record",
                        lambda pid: {"verdict": "REFUTED", "qualifier": None} if pid == "pa" else None)
    files = site.build()
    assert "/r/pa/index.html" in files and "/r/pb/index.html" not in files
    idx = files["/index.html"].decode()
    assert 'class="chip REFUTED"' in idx and "/r/pb/" not in idx
    assert "6 projects pre-registered: 2 supported, 4 refuted, 0 other" in idx
    assert "<script" not in files["/r/pa/index.html"].decode()
    tally_sql = [c[0] for c in fdb.calls if isinstance(c[0], str) and "stage='final'" in c[0]]
    assert tally_sql == ["SELECT doc->>'verdict' AS v, count(*) AS n FROM studio.seals WHERE stage='final' GROUP BY 1"]
    assert not any(isinstance(c[0], str) and "p.verdict" in c[0] for c in fdb.calls)
    hdr = files["/_headers"].decode()
    assert hdr.startswith("/*\n") and "Content-Security-Policy: default-src 'none'; style-src 'self'" in hdr
    assert "X-Content-Type-Options: nosniff" in hdr and "Referrer-Policy:" in hdr


def test_site_deploy_sends_headers_as_form_field_not_asset(monkeypatch):
    posted = {}

    class R:
        def __init__(self, data=None, code=200):
            self._d, self.status_code = data or {}, code

        def raise_for_status(self):
            return self

        def json(self):
            return self._d

    class C:
        def __init__(self, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None):
            return R({"result": {"jwt": "j"}})

        def post(self, url, headers=None, json=None, files=None):
            if url.endswith("check-missing"):
                return R({"result": json["hashes"]})
            if url.endswith("/deployments"):
                posted.update(files)
                return R({"result": {"url": "https://d"}})
            if url.endswith("/upload"):
                posted["uploaded"] = len(json)
            return R({"result": {}})
    monkeypatch.setattr(site.httpx, "Client", C)
    monkeypatch.setattr(site, "secret", lambda n: "x")
    assert site.deploy({"/index.html": b"i", "/_headers": b"/*\n  X: y\n"}) == "https://d"
    import json as _j
    assert "/_headers" not in _j.loads(posted["manifest"][1]) and posted["_headers"] == ("_headers", b"/*\n  X: y\n")
    assert posted["uploaded"] == 1


# --- H6: family similarity and the creation flow ---------------------------------------------------------

def test_family_similarity_scores():
    a = "A 2-layer transformer trained on modular addition groks faster with weight decay 0.1 than with 0.01."
    b = "With weight decay 0.1 a two layer transformer trained on modular addition groks faster than at 0.01"
    c = "Learned positional embeddings beat rotary embeddings on byte-level language modelling at 10M parameters."
    assert family.similarity(a, a) == 1.0
    assert family.similarity(a, b) >= family.THRESHOLD
    assert family.similarity(a, c) < family.THRESHOLD
    assert family.jaccard(family.content_words(a), family.content_words(b)) > 0.5
    assert family.similarity("", a) == 0.0
    projects = [{"id": "p1", "title": "Grokking and weight decay", "hypothesis": b, "verdict": "REFUTED"},
                {"id": "p2", "title": "RoPE vs learned", "hypothesis": c}]
    cands = family.candidates(a, projects)
    assert [x["id"] for x in cands] == ["p1"] and cands[0]["verdict"] == "REFUTED"
    # the title alone can trigger a match
    assert family.candidates("Grokking and weight decay", [{"id": "p3", "title": "grokking & weight-decay", "hypothesis": c}])


HYP = "A 2-layer transformer trained on modular addition groks faster with weight decay 0.1 than with 0.01."


def _create_db(fdb, monkeypatch):
    fdb.on("SELECT id, title, hypothesis, family_id, verdict FROM studio.projects",
           [{"id": "p0", "title": "Grokking", "hypothesis": HYP + " (re-run)", "family_id": "f-p0", "verdict": "REFUTED"}])
    fdb.on("FROM studio.projects WHERE id", lambda s, a: [_project(id=a[0])] if a[0] == "p0" else [])
    made = []
    monkeypatch.setattr(web, "new_project", lambda *a, **k: made.append((a, k)) or "pnew")
    monkeypatch.setattr(web, "allowed_modes", lambda: ["normal"])
    return made


def test_create_with_similar_project_requires_decision(client, fdb, monkeypatch):
    made = _create_db(fdb, monkeypatch)
    base = {"csrf": csrf(), "hypothesis": HYP, "visibility": "private", "gpu_budget": "50", "mode": "normal"}
    r = client.post("/projects", data=base, follow_redirects=False)
    assert r.status_code == 409 and not made
    assert 'value="same:p0"' in r.text and 'value="unrelated"' in r.text and "groks faster" in r.text
    r = client.post("/projects", data={**base, "family_decision": "unrelated", "unrelated_reason": "too short"},
                    follow_redirects=False)
    assert r.status_code == 409 and not made and "at least 20 characters" in r.text
    reason = "Different architecture and a different dataset entirely."
    r = client.post("/projects", data={**base, "family_decision": "unrelated", "unrelated_reason": reason},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/p/pnew"
    (args, kw), = made
    assert kw["parent_id"] is None
    assert kw["family_note"] == {"similar": [{"id": "p0", "score": kw["family_note"]["similar"][0]["score"]}],
                                 "decision": "unrelated", "reason": reason}


def test_create_same_family_sets_parent(client, fdb, monkeypatch):
    made = _create_db(fdb, monkeypatch)
    r = client.post("/projects", data={"csrf": csrf(), "hypothesis": HYP, "family_decision": "same:p0"},
                    follow_redirects=False)
    assert r.status_code == 303 and made[0][1]["parent_id"] == "p0"
    assert client.post("/projects", data={"csrf": csrf(), "hypothesis": HYP,
                                          "family_decision": "same:nope"}).status_code == 400


def test_create_without_similar_projects_goes_straight_through(client, fdb, monkeypatch):
    made = _create_db(fdb, monkeypatch)
    fdb.on("SELECT id, title, hypothesis, family_id, verdict FROM studio.projects", [])
    r = client.post("/projects", data={"csrf": csrf(), "hypothesis": HYP}, follow_redirects=False)
    assert r.status_code == 303 and made[0][1]["parent_id"] is None and made[0][1]["family_note"] is None


def test_new_project_signature_is_compatible():
    import inspect
    sig = inspect.signature(web.new_project)
    assert list(sig.parameters)[:7] == ["owner_id", "hypothesis", "visibility", "gpu_budget", "mode", "parent_id", "title"]


# --- design review loop (2026-11-15): latest round on the gate card, Revise needs a note ---------------------

def test_gate_card_shows_latest_design_round(client, fdb, monkeypatch):
    names = ("design/plan-r1.json", "design/plan-review-r1.json", "design/plan-r3.json", "design/plan-review-r3.json")
    _project_page_db(fdb, monkeypatch, _project(status="waiting_gate", stage="GATE"),
                     arts=[{"name": n, "sha256": "a" * 64, "bytes": 1} for n in names])
    blobs = {"design/plan-r1.json": b'{"summary": "OLD", "predictions": [], "estimate": {}}',
             "design/plan-review-r1.json": b'{"overall": "unsound-old", "findings": []}',
             "design/plan-r3.json": b'{"summary": "NEWEST", "predictions": [], "estimate": {}}',
             "design/plan-review-r3.json": b'{"overall": "sound-new", "findings": []}'}
    monkeypatch.setattr(web.objstore, "load_artefact", lambda pid, name: blobs.get(name))
    r = client.get("/p/p1")
    assert "NEWEST" in r.text and "sound-new" in r.text and "OLD" not in r.text
    assert 'value="revise"' in r.text


def test_revise_requires_a_note(fdb, monkeypatch):
    c = TestClient(web.app)
    H = {"Authorization": "Bearer alt_good"}
    _bearer_db(fdb, "operate")
    _gate_db(fdb, monkeypatch)
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    monkeypatch.setattr(db, "set_project", lambda *a, **k: None)
    assert c.post("/p/p1/gate", data={"decision": "revise", "note": " "}, headers=H).status_code == 400
    assert not sent
    r = c.post("/p/p1/gate", data={"decision": "revise", "note": "train experts longer"}, headers=H,
               follow_redirects=False)
    assert r.status_code == 303 and sent[0][1] == "revise" and sent[0][3] == "train experts longer"
    assert c.post("/p/p1/gate", data={"decision": "bogus"}, headers=H).status_code == 409


# --- model-failure recovery (2026-11-16): paused projects show Resume; resume only when paused -------------

def test_paused_project_shows_resume(client, fdb, monkeypatch):
    _project_page_db(fdb, monkeypatch, _project(status="paused", stage="DESIGN"), arts=[])
    r = client.get("/p/p1")
    assert "Paused: model unavailable" in r.text and 'action="/p/p1/resume"' in r.text


def test_resume_only_when_paused(fdb, monkeypatch):
    c = TestClient(web.app)
    H = {"Authorization": "Bearer alt_good"}
    _bearer_db(fdb, "operate")
    sent = []
    monkeypatch.setattr(web.workflow, "send_resume", lambda *a: sent.append(a))
    flips = []
    monkeypatch.setattr(db, "set_project", lambda *a, **k: flips.append(k))
    fdb.on("FROM studio.projects WHERE id", [_project(status="running")])
    assert c.post("/p/p1/resume", headers=H).status_code == 409 and not sent
    fdb.handlers.insert(0, ("FROM studio.projects WHERE id", [_project(status="paused")]))
    fdb.handlers.insert(0, ("SET status='running' WHERE id=%s AND status='paused'", []))  # lost the race
    assert c.post("/p/p1/resume", headers=H).status_code == 409 and not sent
    fdb.handlers.insert(0, ("SET status='running' WHERE id=%s AND status='paused'", [{"id": "p1"}]))
    r = c.post("/p/p1/resume", headers=H, follow_redirects=False)
    assert r.status_code == 303 and sent and sent[0][0] == "p1"

    def boom(*a):
        raise RuntimeError("dbos down")
    monkeypatch.setattr(web.workflow, "send_resume", boom)
    with pytest.raises(RuntimeError):
        c.post("/p/p1/resume", headers=H)
    assert flips[-1] == {"status": "paused"}  # the button comes back


# --- gate advisor (2026-11-16): recommendation, ledger, "Do this", one decision per gate ----------------------

REC_REVISE = {"action": "revise", "rationale": "F2 <b>needs</b> more seeds", "revise_note": "Use 12 seeds and a 0.2 margin.",
              "addresses": ["F2"], "round": 2}


def test_gate_card_shows_recommendation_ledger_and_do_this(client, fdb, monkeypatch):
    import json as _j
    blobs, _ = _gate_db(fdb, monkeypatch, rec=REC_REVISE)
    ledger = [{"id": "F1", "severity": "major", "title": "fixed one", "status": "fixed", "explanation": "e"},
              {"id": "F2", "severity": "critical", "title": "<i>open</i> one", "status": "open", "rounds_open": 2,
               "explanation": "<script>x()</script>"}]
    blobs["design/findings-r2.json"] = _j.dumps(ledger).encode()
    rows = fdb.handlers[[n for n, _ in fdb.handlers].index("FROM studio.artefacts")][1]
    rows.append({"name": "design/findings-r2.json", "sha256": "f" * 64, "bytes": 1})
    fdb.on("FROM studio.events", [{"kind": "gate", "at": datetime(2026, 11, 16), "stage": "GATE", "message": "m",
                                   "data": {"stop_reason": "plateau: no progress"}}])
    fdb.on("FROM studio.seals", [])
    fdb.on("FROM studio.posts", [])
    monkeypatch.setattr(db, "project_spend", lambda *a: 0.0)
    monkeypatch.setattr(integrity, "final_record", lambda pid: None)
    r = client.get("/p/p1")
    t = r.text
    assert "Advisor recommends: REVISE" in t and "F2 &lt;b&gt;needs&lt;/b&gt; more seeds" in t
    assert "Use 12 seeds and a 0.2 margin." in t and "Findings ledger" in t and "1 open · 1 fixed" in t
    assert t.index("&lt;i&gt;open&lt;/i&gt; one") < t.index("fixed one")  # open first
    assert "<script>x()" not in t and "Design loop stopped: plateau: no progress" in t
    sha = hashlib.sha256(blobs["design/recommendation-r2.json"]).hexdigest()
    assert f'name="rec_sha" value="{sha}"' in t and 'name="round" value="2"' in t and "Do this: revise" in t
    assert f'<textarea name="note" maxlength="{web.GATE_NOTE_MAX}">' in t


def test_do_this_uses_artefact_note_and_rejects_stale(client, fdb, monkeypatch):
    blobs, claims = _gate_db(fdb, monkeypatch, rec=REC_REVISE)
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    sha = hashlib.sha256(blobs["design/recommendation-r2.json"]).hexdigest()
    base = {"csrf": csrf(), "decision": "revise", "round": "2", "note": "forged note from the form"}
    assert client.post("/p/p1/gate", data={**base, "rec_sha": "0" * 64}).status_code == 409  # stale recommendation
    assert client.post("/p/p1/gate", data={**base, "rec_sha": sha, "round": "1"}).status_code == 409  # stale round
    assert client.post("/p/p1/gate", data={**base, "rec_sha": sha, "decision": "reject"}).status_code == 409
    assert not sent and not claims
    r = client.post("/p/p1/gate", data={**base, "rec_sha": sha}, follow_redirects=False)
    assert r.status_code == 303 and sent == [("p1", "revise", f"user:{OWNER['email']}", REC_REVISE["revise_note"], 2)]


def test_gate_double_post_sends_once_and_failed_send_reopens(client, fdb, monkeypatch):
    _gate_db(fdb, monkeypatch)
    sent, flips = [], []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    monkeypatch.setattr(db, "set_project", lambda *a, **k: flips.append(k))
    data = {"csrf": csrf(), "decision": "approve", "round": "2"}
    assert client.post("/p/p1/gate", data=data, follow_redirects=False).status_code == 303
    assert client.post("/p/p1/gate", data=data, follow_redirects=False).status_code == 409
    assert len(sent) == 1 and sent[0][4] == 2
    fdb.handlers.clear()
    _gate_db(fdb, monkeypatch)

    def boom(*a):
        raise RuntimeError("dbos down")
    monkeypatch.setattr(web.workflow, "send_gate", boom)
    with pytest.raises(RuntimeError):
        client.post("/p/p1/gate", data=data)
    assert flips[-1] == {"status": "waiting_gate"}


def test_bearer_cannot_approve_gpu_but_may_revise_and_reject(fdb, monkeypatch):
    c = TestClient(web.app)
    H = {"Authorization": "Bearer alt_good"}
    _bearer_db(fdb, "operate")
    _gate_db(fdb, monkeypatch, gpu_max=12.5)
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    r = c.post("/p/p1/gate", data={"decision": "approve"}, headers=H)
    assert r.status_code == 403 and "cannot approve a design with GPU spend" in r.text and not sent
    r = c.post("/p/p1/gate", data={"decision": "revise", "note": "use the cpu pool instead"}, headers=H, follow_redirects=False)
    assert r.status_code == 303 and sent[-1][1] == "revise" and sent[-1][4] == 2


def test_bearer_cannot_approve_unknown_estimate(fdb, monkeypatch):
    c = TestClient(web.app)
    _bearer_db(fdb, "operate")
    fdb.on("FROM studio.projects WHERE id", [_project(status="waiting_gate")])
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    assert c.post("/p/p1/gate", data={"decision": "approve"}, headers={"Authorization": "Bearer alt_good"}).status_code == 403
    assert not sent


# --- Cloudflare Access SSO (2026-11-16) ----------------------------------------------------------------------

TEAM, AUD = "team-x.cloudflareaccess.com", "aud-tag-123"


@pytest.fixture(scope="module")
def rsa_keys():
    from cryptography.hazmat.primitives.asymmetric import rsa
    return rsa.generate_private_key(public_exponent=65537, key_size=2048), \
        rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def sso(monkeypatch, rsa_keys):
    """SSO on, with the team's JWKS served locally (no network): key id k1 = rsa_keys[0]."""
    import dataclasses
    import json as _j
    import time
    import jwt
    from studio import access
    monkeypatch.setattr(access, "S", dataclasses.replace(access.S, cf_access_team_domain=TEAM, cf_access_aud=AUD))
    access.reset()
    def jwk_of(key, kid):
        j = _j.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        j.update(kid=kid, alg="RS256", use="sig")
        return j
    state = {"down": False, "fetches": 0, "keys": [jwk_of(rsa_keys[0], "k1")], "t": 1_000_000.0, "jwk_of": jwk_of}

    def fetch(self):
        state["fetches"] += 1
        if state["down"]:
            raise jwt.PyJWKClientConnectionError("certs unreachable")
        return {"keys": list(state["keys"])}
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fetch)
    monkeypatch.setattr(access, "_now", lambda: state["t"])

    def mint(key=None, kid="k1", alg="RS256", drop=(), **claims):
        now = int(time.time())
        body = {"aud": [AUD], "iss": f"https://{TEAM}", "iat": now, "exp": now + 600, "email": OWNER["email"],
                "sub": "u1", **claims}
        for k in drop:
            body.pop(k, None)
        if alg == "none":
            return jwt.encode(body, None, algorithm="none")
        if alg == "HS256":
            return jwt.encode(body, "a-shared-secret-of-sufficient-length!", algorithm="HS256", headers={"kid": kid})
        return jwt.encode(body, key or rsa_keys[0], algorithm=alg, headers={"kid": kid})
    yield mint, state
    access.reset()


def _hdr(tok):
    return {"Cf-Access-Jwt-Assertion": tok}


def _sessions_inserted(fdb):
    return [c[1] for c in fdb.calls if isinstance(c[0], str) and c[0].startswith("INSERT INTO studio.sessions")]


def test_access_jwt_valid_opens_access_session(fdb, sso):
    mint, _ = sso
    fdb.on("FROM studio.users WHERE email", [dict(OWNER)])
    c = TestClient(web.app)
    r = c.get("/login?next=/p/p1", headers=_hdr(mint()), follow_redirects=False)
    assert r.status_code == 200 and '<meta http-equiv="refresh" content="0;url=/p/p1">' in r.text
    ck = [x for x in r.headers.get_list("set-cookie") if x.startswith(auth.COOKIE + "=")]
    assert ck and "HttpOnly" in ck[0] and "SameSite=strict" in ck[0]
    (args,) = _sessions_inserted(fdb)
    assert args[1] == OWNER["id"] and args[3] == "access" and args[4] is None  # no step-up from Access alone
    r = c.get("/login?next=//evil.example/x", headers=_hdr(mint()), follow_redirects=False)
    assert 'content="0;url=/"' in r.text  # no open redirect


@pytest.mark.parametrize("case", ["wrong_aud", "wrong_iss", "alg_none", "hs256", "expired", "unknown_email",
                                  "service_token", "jwks_down", "wrong_key", "no_exp", "garbage"])
def test_access_jwt_failures_land_on_password_form(fdb, sso, rsa_keys, case):
    import time
    mint, state = sso
    fdb.on("FROM studio.users WHERE email", lambda s, a: [dict(OWNER)] if a == (OWNER["email"],) else [])
    tok = {"wrong_aud": lambda: mint(aud=["other-app"]),
           "wrong_iss": lambda: mint(iss="https://evil.cloudflareaccess.com"),
           "alg_none": lambda: mint(alg="none"),
           "hs256": lambda: mint(alg="HS256"),
           "expired": lambda: mint(iat=int(time.time()) - 7200, exp=int(time.time()) - 3600),
           "unknown_email": lambda: mint(email="stranger@example.org"),
           "service_token": lambda: mint(drop=("email",), common_name="svc.access"),
           "jwks_down": lambda: mint(),
           "wrong_key": lambda: mint(key=rsa_keys[1]),
           "no_exp": lambda: mint(drop=("exp",)),
           "garbage": lambda: "not.a.jwt"}[case]()
    state["down"] = case == "jwks_down"
    c = TestClient(web.app)
    r = c.get("/login", headers=_hdr(tok), follow_redirects=False)
    assert r.status_code == 200 and 'action="/login"' in r.text and 'name="password"' in r.text
    assert not _sessions_inserted(fdb)
    assert not any(x.startswith(auth.COOKIE + "=") for x in r.headers.get_list("set-cookie"))


def test_access_keeps_last_good_keys_on_outage_for_a_limited_time(fdb, sso):
    from studio import access
    mint, state = sso
    assert access.verify(mint()) == OWNER["email"] and state["fetches"] == 1
    state["down"] = True
    state["t"] += access.JWKS_LIFESPAN_S + 1  # key set stale: refetch fails on the network -> last good keys
    assert access.verify(mint()) == OWNER["email"] and state["fetches"] == 2
    state["t"] += access.LAST_GOOD_TTL_S  # outage outlasts the last-good window
    assert access.verify(mint()) is None


def test_access_rotated_kid_rejected_while_key_server_is_up(fdb, sso, rsa_keys):
    from studio import access
    mint, state = sso
    assert access.verify(mint()) == OWNER["email"]
    state["keys"] = [state["jwk_of"](rsa_keys[1], "k2")]  # k1 rotated out
    state["t"] += access.JWKS_LIFESPAN_S + 1
    assert access.verify(mint()) is None  # server reachable and k1 gone: no fallback to the cached k1
    assert access.verify(mint(key=rsa_keys[1], kid="k2")) == OWNER["email"]


def test_access_unknown_kid_refetch_rate_limited(fdb, sso, rsa_keys):
    from studio import access
    mint, state = sso
    assert access.verify(mint()) == OWNER["email"] and state["fetches"] == 1
    state["t"] += access.REFETCH_MIN_S + 1
    rogue = mint(key=rsa_keys[1], kid="kX")
    assert access.verify(rogue) is None and state["fetches"] == 2  # one refetch for an unknown kid
    for _ in range(5):  # further unknown kids within a minute: rejected without fetching
        state["t"] += 5
        assert access.verify(mint(key=rsa_keys[1], kid="kY")) is None
    assert state["fetches"] == 2
    assert access.verify(mint()) == OWNER["email"] and state["fetches"] == 2  # cached kid unaffected
    state["keys"].append(state["jwk_of"](rsa_keys[1], "kY"))
    state["t"] += access.REFETCH_MIN_S
    assert access.verify(mint(key=rsa_keys[1], kid="kY")) == OWNER["email"] and state["fetches"] == 3


def test_signout_with_sso_does_not_sign_back_in(fdb, sso, monkeypatch):
    mint, _ = sso
    fdb.on("FROM studio.users WHERE email", [dict(OWNER)])
    monkeypatch.setattr(auth, "user_for", lambda tok: {**OWNER, "_sess_via": "access"} if tok == SESSION else None)
    c = TestClient(web.app)
    c.cookies.set(auth.COOKIE, SESSION)
    H = _hdr(mint())
    r = c.post("/logout", data={"csrf": csrf()}, headers=H, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/signed-out"
    assert any(x.startswith(web.SIGNED_OUT_COOKIE + "=") for x in r.headers.get_list("set-cookie"))
    c.cookies.delete(auth.COOKIE)
    page_ = c.get("/signed-out")
    assert 'href="/login?sso=1"' in page_.text and 'href="/cdn-cgi/access/logout"' in page_.text
    r = c.get("/login", headers=H, follow_redirects=False)  # just signed out: no auto sign-in
    assert 'name="password"' in r.text and "Continue as owner@example.org" in r.text and not _sessions_inserted(fdb)
    r = c.get("/login?sso=1", headers=H, follow_redirects=False)  # explicit "sign in again"
    assert "http-equiv=\"refresh\"" in r.text and len(_sessions_inserted(fdb)) == 1
    assert any(x.startswith(web.SIGNED_OUT_COOKIE + "=") and ("Max-Age=0" in x or 'expires=' in x.lower())
               for x in r.headers.get_list("set-cookie"))


def test_signout_without_sso_unchanged(client, fdb):
    r = client.post("/logout", data={"csrf": csrf()}, follow_redirects=False)
    assert r.headers["location"] == "/login"
    assert not any(x.startswith(web.SIGNED_OUT_COOKIE + "=") for x in r.headers.get_list("set-cookie"))


def test_login_with_existing_access_session_does_not_mint(fdb, sso, monkeypatch):
    mint, _ = sso
    fdb.on("FROM studio.users WHERE email", [dict(OWNER)])
    monkeypatch.setattr(auth, "user_for", lambda tok: {**OWNER, "_sess_via": "access"} if tok == SESSION else None)
    c = TestClient(web.app)
    c.cookies.set(auth.COOKIE, SESSION)
    r = c.get("/login?next=/p/p1", headers=_hdr(mint()), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/p/p1" and not _sessions_inserted(fdb)
    assert not any(c[0] == "event" for c in fdb.calls)  # no login audit spam
    # a session for a different email does not count: a new session is opened for the JWT's user
    r = c.get("/login", headers=_hdr(mint(email="OWNER@example.org")), follow_redirects=False)
    assert r.status_code == 303  # same address, case-insensitive
    monkeypatch.setattr(auth, "user_for", lambda tok: None)
    r = c.get("/login", headers=_hdr(mint()), follow_redirects=False)
    assert r.status_code == 200 and len(_sessions_inserted(fdb)) == 1


def test_access_off_when_either_setting_missing(monkeypatch, sso):
    import dataclasses
    from studio import access
    mint, state = sso
    for team, aud in (("", AUD), (TEAM, "")):
        monkeypatch.setattr(access, "S", dataclasses.replace(access.S, cf_access_team_domain=team, cf_access_aud=aud))
        assert not access.enabled() and access.verify(mint()) is None
    assert state["fetches"] == 0


def test_spoofed_email_header_alone_is_ignored(fdb, sso):
    fdb.on("FROM studio.users WHERE email", [dict(OWNER)])
    c = TestClient(web.app)
    H = {"Cf-Access-Authenticated-User-Email": OWNER["email"]}
    r = c.get("/login", headers=H, follow_redirects=False)
    assert 'name="password"' in r.text and not _sessions_inserted(fdb)
    r = c.get("/p/p1", headers=H, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login?next=")


def test_access_session_needs_matching_jwt_on_every_request(fdb, sso, monkeypatch):
    mint, _ = sso
    monkeypatch.setattr(auth, "user_for", lambda tok: {**OWNER, "_sess_via": "access"} if tok == SESSION else None)
    fdb.on("SELECT * FROM studio.projects ORDER BY", [])
    monkeypatch.setattr(db, "month_spend", lambda k: 0.0)
    c = TestClient(web.app)
    c.cookies.set(auth.COOKIE, SESSION)
    assert c.get("/", follow_redirects=False).status_code == 303  # no header: anonymous
    assert c.get("/", headers=_hdr(mint(email="other@example.org")), follow_redirects=False).status_code == 303
    assert c.get("/", headers=_hdr(mint())).status_code == 200


def test_password_session_unaffected_by_missing_jwt(client, fdb, sso, monkeypatch):
    fdb.on("SELECT * FROM studio.projects ORDER BY", [])
    monkeypatch.setattr(db, "month_spend", lambda k: 0.0)
    assert client.get("/").status_code == 200  # break-glass: password+TOTP sessions work without Access


def test_stepup_required_for_gpu_approve_and_publish_not_revise(client, fdb, sso, monkeypatch):
    from datetime import timedelta
    _gate_db(fdb, monkeypatch, gpu_max=40)
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    r = client.post("/p/p1/gate", data={"csrf": csrf(), "decision": "approve"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/stepup?next=%2Fp%2Fp1" and not sent
    r = client.post("/p/p1/gate", data={"csrf": csrf(), "decision": "revise", "note": "smaller model please"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/p/p1" and sent[-1][1] == "revise"
    order = _publish_db(fdb, monkeypatch, CLEAN)
    r = client.post("/posts/p1/approve", data={"csrf": csrf()}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/stepup") and order == []
    r = client.post("/posts/p1/retract", data={"csrf": csrf(), "reason": "r" * 30}, follow_redirects=False)
    assert r.headers["location"].startswith("/stepup") and order == []
    assert client.post("/logout-all", data={"csrf": csrf()}, follow_redirects=False).headers["location"].startswith("/stepup")
    # a fresh step-up lets the same requests through
    now = datetime.now(timezone.utc)
    monkeypatch.setattr(auth, "user_for", lambda tok: {**OWNER, "_stepup_at": now - timedelta(minutes=2)} if tok == SESSION else None)
    fdb.handlers.clear()
    _gate_db(fdb, monkeypatch, gpu_max=40)
    r = client.post("/p/p1/gate", data={"csrf": csrf(), "decision": "approve"}, follow_redirects=False)
    assert r.headers["location"] == "/p/p1" and sent[-1][1] == "approve"
    order = _publish_db(fdb, monkeypatch, CLEAN)
    assert client.post("/posts/p1/approve", data={"csrf": csrf()}, follow_redirects=False).status_code == 303
    assert order[0] == "reveal"
    # ... but not a stale one
    monkeypatch.setattr(auth, "user_for", lambda tok: {**OWNER, "_stepup_at": now - timedelta(minutes=20)} if tok == SESSION else None)
    r = client.post("/posts/p1/approve", data={"csrf": csrf()}, follow_redirects=False)
    assert r.headers["location"].startswith("/stepup")


def test_zero_dollar_approve_needs_no_stepup(client, fdb, sso, monkeypatch):
    _gate_db(fdb, monkeypatch, gpu_max=0)
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    r = client.post("/p/p1/gate", data={"csrf": csrf(), "decision": "approve"}, follow_redirects=False)
    assert r.headers["location"] == "/p/p1" and sent


def test_stepup_routes(client, fdb, sso, monkeypatch):
    got = []
    monkeypatch.setattr(auth, "stepup", lambda tok, code, ip: got.append((tok, code)) or code == "123456")
    monkeypatch.setattr(auth, "user_for", lambda tok: {**OWNER, "totp_secret": "JBSWY3DPEHPK3PXP"} if tok == SESSION else None)
    r = client.get("/stepup?next=/posts")
    assert r.status_code == 200 and 'name="next" value="/posts"' in r.text
    assert client.post("/stepup", data={"csrf": "bad", "code": "123456", "next": "/posts"}).status_code == 403
    r = client.post("/stepup", data={"csrf": csrf(), "code": "000000", "next": "/posts"}, follow_redirects=False)
    assert r.headers["location"] == "/stepup?next=%2Fposts&err=1"
    r = client.post("/stepup", data={"csrf": csrf(), "code": "123456", "next": "https://evil.example"}, follow_redirects=False)
    assert r.headers["location"] == "/" and got[-1] == (SESSION, "123456")


def test_auth_stepup_single_use_and_throttled(fdb, monkeypatch):
    import base64
    sec = base64.b32encode(RFC_KEY).decode()
    monkeypatch.setattr(auth, "user_for", lambda tok: {**OWNER, "totp_secret": sec} if tok == "s" else None)
    fdb.on("SELECT count(*) FILTER", [{"pair": 0, "ipn": 0}])
    last = {"step": None}

    def upd(sql, args):
        if last["step"] is None or last["step"] < args[0]:
            last["step"] = args[0]
            return [{"id": 1}]
        return []
    fdb.on("UPDATE studio.users SET totp_last_step", upd)
    code = auth.totp(sec)
    assert auth.stepup("s", code, "203.0.113.1") and not auth.stepup("s", code, "203.0.113.1")  # replay refused
    assert any(isinstance(c[0], str) and c[0].startswith("UPDATE studio.sessions SET stepup_at") for c in fdb.calls)
    fdb.on("SELECT count(*) FILTER", [{"pair": 8, "ipn": 0}])
    assert not auth.stepup("s", auth.totp(sec, at=__import__("time").time() + 30), "203.0.113.1")
    assert not auth.stepup("nope", code, "203.0.113.1")


def test_totp_login_sets_stepup(fdb, monkeypatch):
    import base64
    sec = base64.b32encode(RFC_KEY).decode()
    fdb.on("FROM studio.mfa_challenges c JOIN", [{"token_hash": "h", "tries": 0, "id": 1, "email": "o@x.example", "totp_secret": sec}])
    fdb.on("SELECT count(*) FILTER", [{"pair": 0, "ipn": 0}])
    fdb.on("UPDATE studio.users SET totp_last_step", [{"id": 1}])
    assert auth.login_totp("challenge", auth.totp(sec), "203.0.113.4")
    (args,) = _sessions_inserted(fdb)
    assert args[3] == "password" and args[4] is not None


def test_client_ip_trusts_cf_header_only_with_verified_jwt(sso):
    from starlette.requests import Request as R
    mint, _ = sso

    def req(headers):
        return R({"type": "http", "method": "GET", "path": "/", "query_string": b"", "client": ("192.0.2.9", 1),
                  "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]})
    assert web.client_ip(req({"cf-connecting-ip": "198.51.100.6"})) == "192.0.2.9"
    assert web.client_ip(req({"cf-connecting-ip": "203.0.113.4", **_hdr(mint())})) == "203.0.113.4"


def test_sso_unset_behaviour_identical(client, fdb, monkeypatch, rsa_keys):
    """Env unset: no JWT is read, the redirect is plain /login, cf-connecting-ip is used as before, and a GPU
    approval by the owner's session needs no step-up."""
    import jwt
    from starlette.requests import Request as R
    from studio import access
    assert not access.enabled()
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda self: (_ for _ in ()).throw(AssertionError("JWKS fetched")))
    c = TestClient(web.app)
    tok = jwt.encode({"email": OWNER["email"]}, rsa_keys[0], algorithm="RS256")
    r = c.get("/login", headers=_hdr(tok))
    assert 'name="password"' in r.text
    assert c.get("/p/p1", follow_redirects=False).headers["location"] == "/login"
    rq = R({"type": "http", "method": "GET", "path": "/", "query_string": b"", "client": ("192.0.2.9", 1),
            "headers": [(b"cf-connecting-ip", b"203.0.113.4")]})
    assert web.client_ip(rq) == "203.0.113.4"
    _gate_db(fdb, monkeypatch, gpu_max=40)
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    r = client.post("/p/p1/gate", data={"csrf": csrf(), "decision": "approve"}, follow_redirects=False)
    assert r.headers["location"] == "/p/p1" and sent


def test_bearer_routes_unchanged_with_sso_on(fdb, sso, monkeypatch):
    c = TestClient(web.app)
    _bearer_db(fdb, "operate")
    _gate_db(fdb, monkeypatch)
    sent = []
    monkeypatch.setattr(web.workflow, "send_gate", lambda *a: sent.append(a))
    r = c.post("/p/p1/gate", data={"decision": "approve"}, headers={"Authorization": "Bearer alt_good"},
               follow_redirects=False)
    assert r.status_code == 303 and sent  # drive.py on 127.0.0.1:8080 carries no Access JWT and needs none
    assert c.get("/", headers={"Authorization": "Bearer alt_bad"}, follow_redirects=False).status_code == 401


def test_migration_008_is_additive():
    sql = (web.db.MIGRATIONS / "008_access.sql").read_text()
    assert "ADD COLUMN IF NOT EXISTS via text NOT NULL DEFAULT 'password'" in sql
    assert "ADD COLUMN IF NOT EXISTS stepup_at timestamptz" in sql and "GRANT UPDATE (stepup_at)" in sql
    assert "DROP" not in sql.upper()


# --- brand: static assets, favicon, self-hosted fonts --------------------------------------------------------

def test_static_serves_favicon_and_fonts_with_types(fdb):
    c = TestClient(web.app)
    r = c.get("/static/favicon.svg")
    assert r.status_code == 200 and r.headers["content-type"] == "image/svg+xml"
    assert r.content.startswith(b"<svg") and "max-age" in r.headers["cache-control"]
    assert r.headers["x-content-type-options"] == "nosniff"
    f = c.get("/static/fonts/inter-latin-500-normal.woff2")
    assert f.status_code == 200 and f.headers["content-type"] == "font/woff2" and f.content[:4] == b"wOF2"
    assert "immutable" in f.headers["cache-control"]
    png = c.get("/static/apple-touch-icon.png")
    assert png.status_code == 200 and png.content[:8] == b"\x89PNG\r\n\x1a\n"


@pytest.mark.parametrize("path", ["/static/../web.py", "/static/..%2Fweb.py", "/static/%2e%2e/web.py",
                                  "/static/fonts/..%2F..%2Fweb.py", "/static/..%5Cweb.py", "/static/nope.svg",
                                  "/static/", "/static/fonts", "/static/..%2F..%2Fpyproject.toml"])
def test_static_rejects_traversal_and_unknown(fdb, path):
    r = TestClient(web.app).get(path)
    assert r.status_code == 404
    assert b"import " not in r.content and b"[project]" not in r.content


def test_static_route_refuses_paths_outside_static_dir(fdb):
    assert (site.STATIC_DIR.parent / "web.py").is_file()  # positive control: the traversal target exists
    for name in ("../web.py", "..\\web.py", "fonts/../../web.py", str(site.STATIC_DIR.parent / "web.py")):
        with pytest.raises(web.HTTPException) as e:
            web.static(name)
        assert e.value.status_code == 404
    assert web.static("favicon.svg").status_code == 200


def test_page_has_favicon_brand_and_font_src(fdb):
    c = TestClient(web.app)
    r = c.get("/login")
    assert '<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">' in r.text
    assert 'rel="apple-touch-icon"' in r.text and 'class="brand"' in r.text
    pol = r.headers["content-security-policy"]
    assert "font-src 'self'" in pol and "img-src 'self' data:" in pol
    assert "fonts.googleapis" not in r.text and "fonts.gstatic" not in r.text  # self-hosted only
    urls = re.findall(r"url\(([^)]+)\)", web.CSS)
    assert len(urls) == 4
    for m in urls:
        assert m.startswith("/static/fonts/") and c.get(m).status_code == 200


def test_site_build_ships_brand_assets_and_font_src(fdb):
    fdb.on("WHERE stage='final' GROUP BY 1", [])
    files = site.build()
    for p in ("/static/favicon.svg", "/static/logo.svg", "/static/apple-touch-icon.png",
              "/static/fonts/inter-latin-400-normal.woff2", "/static/fonts/jetbrains-mono-latin-500-normal.woff2"):
        assert files.get(p)
    assert "font-src 'self'" in files["/_headers"].decode()
    idx = files["/index.html"].decode()
    assert 'href="/static/favicon.svg"' in idx and 'href="https://thebot.club"' in idx
    assert site._content_type("/static/fonts/x.woff2") == "font/woff2"
    assert site._content_type("/static/favicon.svg") == "image/svg+xml"


def test_site_static_files_skip_dotfiles_and_unknown_types(tmp_path, monkeypatch):
    from studio import site
    (tmp_path / "fonts").mkdir()
    for n in ("logo.svg", "fonts/a.woff2", ".DS_Store", "x.map", "notes.md~", "fonts/.hidden.svg"):
        (tmp_path / n).write_bytes(b"x")
    monkeypatch.setattr(site, "STATIC_DIR", tmp_path)
    assert sorted(site.static_files()) == ["/static/fonts/a.woff2", "/static/logo.svg"]
