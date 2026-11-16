"""ArchLab Studio web app (app.archlab.app): pose a hypothesis, watch it run, approve compute,
read the report, approve publication.

Callers are either a browser session (cookie, CSRF-checked) or an API token (Authorization: Bearer,
scope read|operate, CSRF-exempt because it carries no cookie). Publication, resolution, retraction and
sign-out need a browser session."""
import html
import json
import secrets
import re
from datetime import datetime, timezone
from urllib.parse import urlencode

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

from . import access, attachments, auth, db, family, integrity, objstore, site, workflow
from .config import S

app = FastAPI(title="ArchLab Studio", docs_url=None, redoc_url=None, openapi_url=None)

CSS = site.CSS + """
.wrap{max-width:980px}
input,textarea,select{font:400 16px/1.4 var(--sans);width:100%;padding:11px 12px;border:1px solid var(--line2);
  border-radius:6px;background:var(--panel);color:var(--fg);transition:border-color .15s}
input::placeholder,textarea::placeholder{color:#7d8179}
input:hover,textarea:hover,select:hover{border-color:rgba(242,242,236,.34)}
input:focus,textarea:focus,select:focus{outline:none;border-color:var(--lime);box-shadow:0 0 0 3px rgba(200,255,74,.16)}
select option{background:var(--panel2);color:var(--fg)}
input[type=file]{padding:9px 10px;color:var(--body)}
input[type=file]::file-selector-button{font:500 13px var(--sans);margin-right:12px;padding:7px 12px;border-radius:4px;
  border:1px solid var(--line2);background:var(--panel2);color:var(--fg);cursor:pointer}
input[type=radio],input[type=checkbox]{width:auto;accent-color:var(--lime)}
textarea{min-height:140px}
label{display:block;font:500 11px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--muted);margin:18px 0 7px}
button,.btn{font:600 14px/1.2 var(--sans);letter-spacing:-.005em;padding:11px 18px;border-radius:6px;border:1px solid var(--lime);
  background:var(--lime);color:var(--ink)!important;cursor:pointer;text-decoration:none;display:inline-block;transition:background .15s,border-color .15s,color .15s}
button:hover,.btn:hover{background:#d6ff73;border-color:#d6ff73}
button.ghost,button[value=revise]{background:transparent;color:var(--fg)!important;border-color:var(--line2)}
button.ghost:hover,button[value=revise]:hover{border-color:var(--lime);color:var(--lime)!important}
button.danger{background:rgba(239,68,68,.1);color:var(--red)!important;border-color:rgba(239,68,68,.5)}
button.danger:hover{background:rgba(239,68,68,.18);border-color:var(--red)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:22px 24px;margin:20px 0}
.card.gate{border-color:rgba(245,165,36,.32);border-left:2px solid var(--amber);background:var(--panel)}
.card.gate h2{font-size:20px}
.card form:first-child label:first-of-type,.card>label:first-child{margin-top:0}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.tl{font:14px/1.5 var(--sans);list-style:none;padding:0;margin:0;border-top:1px solid var(--line)}
.tl li{padding:10px 0;border-bottom:1px solid var(--line)}
.tl .k{display:inline-block;min-width:78px;color:var(--muted);font:500 12px var(--mono);letter-spacing:.02em}
.tl .warn{color:var(--amber)}.tl .error{color:var(--red)}.tl .seal{color:var(--lime);font-weight:500}.tl .gate{color:var(--amber);font-weight:500}
.tl .warn b,.tl .error b,.tl .seal b,.tl .gate b{color:inherit}
.stages{display:flex;flex-wrap:wrap;gap:6px;margin:18px 0 6px}.stages span{font:500 10.5px/1 var(--mono);
  letter-spacing:.12em;text-transform:uppercase;padding:6px 8px 5px;border-radius:4px;background:transparent;color:#7d8179;border:1px solid var(--line)}
.stages span.done{background:var(--lime-dim);color:var(--lime);border-color:rgba(200,255,74,.3)}
.stages span.cur{background:var(--lime);color:var(--ink);border-color:var(--lime)}
.small{font:400 13.5px/1.6 var(--sans);color:var(--muted)}
.report{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 32px 28px;margin:24px 0}
.err{color:var(--red)}.narrow{max-width:420px}.grow{flex:1}.mt0{margin-top:0}
.review{padding-left:18px}.review li{margin:8px 0}
.sev{font:500 10.5px/1 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--amber);margin-right:8px}
.files{font:13px/1.6 var(--sans);color:var(--muted);margin:6px 0 0;padding-left:18px}
.cands label{font:400 15px/1.5 var(--sans);letter-spacing:0;text-transform:none;color:var(--body);display:flex;gap:10px;align-items:baseline}
@media (max-width:640px){.grid{grid-template-columns:1fr}.card{padding:18px 16px}.report{padding:4px 16px 20px}
  .row button,.row .btn{flex:1 1 auto}h1{word-break:break-word}}
"""

MAX_BODY = 100 * 1024 * 1024


@app.middleware("http")
async def body_cap(request: Request, call_next):
    """Refuse oversized uploads before they are spooled to disk (Cloudflare also caps bodies at 100 MB)."""
    try:
        n = int(request.headers.get("content-length") or 0)
    except ValueError:
        n = MAX_BODY + 1
    if n > MAX_BODY:
        return PlainTextResponse("request too large", status_code=413)
    return await call_next(request)


# Fixed text only: never interpolate request or model data into an inline script.
RELOAD_JS = "setTimeout(()=>location.reload(),20000)"
MFA_COOKIE = "archlab_mfa"


def csp(nonce: str) -> str:
    return (f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; img-src 'self' data:; "
            "font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


def page(title: str, body: str, user: dict | None = None, *, script: str = "", status_code: int = 200,
         head: str = "") -> HTMLResponse:
    nonce = secrets.token_urlsafe(18)
    nav = (f'<nav><a href="/">Projects</a><a href="/posts">Publishing</a><a href="{S.site_url}">Public site</a>'
           f'<a href="/logout">Sign out</a></nav>') if user else ""
    js = f'<script nonce="{nonce}">{script}</script>' if script else ""
    return HTMLResponse(f"""<!doctype html><html lang="en"><head><meta charset="utf-8">{head}
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title>{site.ICON_LINKS}
<style nonce="{nonce}">{CSS}</style></head><body><div class="wrap"><header class="site">{site.brand("studio")}{nav}</header>
{body}</div>{js}</body></html>""", status_code=status_code,
                        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Content-Security-Policy": csp(nonce),
                                 "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff"})


def esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


# --- who is calling --------------------------------------------------------------------------------------

def _bearer(req: Request) -> str | None:
    h = req.headers.get("authorization", "")
    return h[7:].strip() if h[:7].lower() == "bearer " else None


def access_email(req: Request) -> str | None:
    """The email of the request's verified Cloudflare Access JWT (None when SSO is off or the JWT is bad).
    Never the unsigned Cf-Access-Authenticated-User-Email header."""
    if not access.enabled():
        return None
    if not hasattr(req.state, "access_email"):
        req.state.access_email = access.verify(req.headers.get(access.HEADER))
    return req.state.access_email


def current(req: Request) -> dict | None:
    """An API token (Authorization: Bearer) or a browser session. A request that presents a bearer token is
    judged on the token alone; its cookies are ignored. A session opened through Cloudflare Access is valid
    only while the request carries a verified Access JWT for the same email."""
    tok = _bearer(req)
    if tok is not None:
        u = auth.user_for_bearer(tok)
        return {**u, "_via": "bearer"} if u else None
    st = req.cookies.get(auth.COOKIE)
    u = auth.user_for(st)
    if u and u.get("_sess_via") == "access" and access_email(req) != str(u["email"]).strip().lower():
        return None
    return {**u, "_via": "session", "_session": st, "_scope": None} if u else None


def _safe_next(n: str | None) -> str:
    """Local paths only (no open redirect)."""
    n = (n or "").strip()
    if not n.startswith("/") or n.startswith("//") or n.startswith("/\\") or any(c in n for c in "\r\n\t"):
        return "/"
    return n


def need(req: Request, scope: str = "read") -> dict:
    """scope: read | operate (an API token must hold it) | session (browser session only; tokens refused)."""
    u = current(req)
    if not u:
        if _bearer(req) is not None:
            raise HTTPException(401, "invalid or expired token")
        loc = "/login"
        if access.enabled() and req.method == "GET" and req.url.path != "/":
            path = req.url.path + (f"?{req.url.query}" if req.url.query else "")
            loc = "/login?" + urlencode({"next": _safe_next(path)})
        raise HTTPException(303, headers={"Location": loc})
    if u["_via"] == "bearer" and (scope == "session" or not auth.scope_allows(u["_scope"], scope)):
        raise HTTPException(403, "this token's scope does not allow that")
    return u


STEPUP_MINUTES = 15


def stepup_required() -> bool:
    """Step-up (a fresh TOTP code) guards spend and publication once Access is the login. With SSO off the
    password + TOTP login is the only way in and nothing changes (owner decision 2026-11-16)."""
    return access.enabled()


def need_fresh(req: Request, u: dict, back: str, minutes: int = STEPUP_MINUTES) -> None:
    """Raise a redirect to /stepup unless this browser session verified TOTP within `minutes`."""
    if not stepup_required():
        return
    if u["_via"] != "session":
        raise HTTPException(403, "this needs the owner's browser session")
    if not auth.fresh(u, minutes):
        raise HTTPException(303, headers={"Location": "/stepup?" + urlencode({"next": _safe_next(back)})})


def csrf_ok(req: Request, u: dict, token: str) -> bool:
    """Bearer requests carry no cookie, so they cannot be forged cross-site: exempt. Sessions: the token
    must be HMAC(key, session hash) of THIS session."""
    return u["_via"] == "bearer" or auth.csrf_verify(u.get("_session"), token)


def csrf_field(u: dict) -> str:
    return f'<input type="hidden" name="csrf" value="{esc(auth.csrf_token(u.get("_session")))}">'


def client_ip(req: Request) -> str:
    """With SSO on, cf-connecting-ip is trusted only on requests that carry a verified Access JWT (anything
    else did not come through Cloudflare); otherwise the socket peer. With SSO off: unchanged."""
    peer = req.client.host if req.client else ""
    if access.enabled() and not access_email(req):
        return peer
    return req.headers.get("cf-connecting-ip") or peer


def _secure(req: Request) -> bool:
    return req.url.scheme == "https" or req.headers.get("x-forwarded-proto") == "https"


@app.get("/healthz", response_class=PlainTextResponse)
def healthz():
    db.q1("SELECT 1")
    return "ok"


@app.get("/static/{name:path}")
def static(name: str):
    """Brand assets (logo, favicon, self-hosted fonts): read-only, public, and only regular files under
    studio/static with a known type. Anything that resolves outside that directory is a 404."""
    base = site.STATIC_DIR
    try:
        f = (base / name).resolve()
    except (OSError, ValueError):
        raise HTTPException(404, "not found")
    ctype = site.STATIC_TYPES.get(f.suffix.lower())
    if not name or not ctype or not f.is_relative_to(base) or not f.is_file():
        raise HTTPException(404, "not found")
    cache = "public, max-age=31536000, immutable" if f.suffix.lower() == ".woff2" else "public, max-age=86400"
    return Response(f.read_bytes(), media_type=ctype,
                    headers={"Cache-Control": cache, "X-Content-Type-Options": "nosniff",
                             "Content-Security-Policy": "default-src 'none'; sandbox"})


# --- sign in / out ---------------------------------------------------------------------------------------

def _prelogin(req: Request, r: Response, value: str) -> Response:
    r.set_cookie(auth.PRELOGIN_COOKIE, value, httponly=True, secure=_secure(req), samesite="strict",
                 max_age=auth.PRELOGIN_SECONDS, path="/login")
    return r


def prelogin_ok(req: Request, given: str) -> bool:
    """Login CSRF: double-submit of a short-lived, httponly, SameSite=Strict pre-login cookie."""
    have = req.cookies.get(auth.PRELOGIN_COOKIE, "")
    return bool(given) and bool(have) and secrets.compare_digest(given, have)


@app.get("/login")
def login_form(req: Request, err: str = "", next: str = "", sso: str = ""):  # noqa: A002 - query param "next"
    sso_link = ""
    if not err and (email := access_email(req)):
        u = current(req)
        if u and u["_via"] == "session" and str(u["email"]).strip().lower() == email:
            return RedirectResponse(_safe_next(next), 303)  # already signed in: keep the session (and its step-up)
        # right after an explicit sign-out, only the "sign in again" link (sso=1) signs in from the JWT
        if sso == "1" or not req.cookies.get(SIGNED_OUT_COOKIE):
            tok = auth.access_session(email)  # existing users only; an unknown email gets the password form
            if tok:
                return _access_signed_in(req, tok, _safe_next(next))
        else:
            sso_link = (f'<p><a class="btn" href="/login?{esc(urlencode({"sso": "1", "next": _safe_next(next)}))}">'
                        f'Continue as {esc(email)} (Cloudflare Access)</a></p>')
    pre = secrets.token_urlsafe(24)
    msg = ('<p class="small err">Sign-in failed.</p>' if err else "") + sso_link
    r = page("Sign in · ArchLab Studio", f"""<h1>Sign in</h1>{msg}<form method="post" action="/login" class="card narrow">
<input type="hidden" name="lcsrf" value="{pre}">
<label>Email</label><input name="email" type="email" autocomplete="username" required>
<label>Password</label><input name="password" type="password" autocomplete="current-password" required>
<p><button>Sign in</button></p></form>""")
    return _prelogin(req, r, pre)


def _signed_in(req: Request, tok: str) -> Response:
    r = RedirectResponse("/", 303)
    r.set_cookie(auth.COOKIE, tok, httponly=True, secure=_secure(req), samesite="strict", max_age=S.session_days * 86400)
    r.delete_cookie(auth.PRELOGIN_COOKIE, path="/login")
    r.delete_cookie(MFA_COOKIE, path="/login")
    r.delete_cookie("archlab_csrf")  # the old readable CSRF cookie is no longer used
    if req.cookies.get(SIGNED_OUT_COOKIE):
        r.delete_cookie(SIGNED_OUT_COOKIE)
    return r


def _access_signed_in(req: Request, tok: str, nxt: str) -> Response:
    """Session cookie + a same-site hop to `nxt`. A 303 would not do: the Access sign-in arrives on a
    cross-site redirect chain, and a SameSite=Strict cookie is not sent on the rest of that chain, so the
    next page would see no session. A meta refresh starts a new, same-site navigation."""
    url = esc(nxt)
    r = page("Signed in · ArchLab Studio", f'<h1>Signed in</h1><p><a href="{url}">Continue</a></p>',
             head=f'<meta http-equiv="refresh" content="0;url={url}">')
    r.set_cookie(auth.COOKIE, tok, httponly=True, secure=_secure(req), samesite="strict", max_age=S.session_days * 86400)
    r.delete_cookie(auth.PRELOGIN_COOKIE, path="/login")
    r.delete_cookie(MFA_COOKIE, path="/login")
    r.delete_cookie(SIGNED_OUT_COOKIE)
    return r


@app.post("/login")
def login(req: Request, email: str = Form(...), password: str = Form(...), lcsrf: str = Form("")):
    if not prelogin_ok(req, lcsrf):
        return RedirectResponse("/login?err=1", 303)
    kind, tok = auth.login_step(email, password, client_ip(req))
    if kind == "ok":
        return _signed_in(req, tok)
    if kind != "mfa":
        return RedirectResponse("/login?err=1", 303)
    pre = secrets.token_urlsafe(24)
    r = page("Verification code · ArchLab Studio", f"""<h1>Verification code</h1>
<form method="post" action="/login/totp" class="card narrow"><input type="hidden" name="lcsrf" value="{pre}">
<label>6-digit code from your authenticator app</label>
<input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus>
<p><button>Verify</button></p></form>""")
    r.set_cookie(MFA_COOKIE, tok, httponly=True, secure=_secure(req), samesite="strict",
                 max_age=auth.MFA_SECONDS, path="/login")
    return _prelogin(req, r, pre)


@app.post("/login/totp")
def login_totp(req: Request, code: str = Form(...), lcsrf: str = Form("")):
    if not prelogin_ok(req, lcsrf):
        return RedirectResponse("/login?err=1", 303)
    tok = auth.login_totp(req.cookies.get(MFA_COOKIE, ""), code, client_ip(req))
    if not tok:
        r = RedirectResponse("/login?err=1", 303)
        r.delete_cookie(MFA_COOKIE, path="/login")
        return r
    return _signed_in(req, tok)


@app.get("/logout")
def logout_page(req: Request):
    u = current(req)
    if not u or u["_via"] != "session":
        return RedirectResponse("/login", 303)
    return page("Sign out · ArchLab Studio", f"""<h1>Sign out</h1><div class="card narrow">
<form method="post" action="/logout">{csrf_field(u)}<p><button>Sign out</button></p></form>
<form method="post" action="/logout-all">{csrf_field(u)}<p class="small">Ends every session of {esc(u['email'])}, on every device.</p>
<p><button class="danger">Sign out everywhere</button></p></form></div>""", u)


SIGNED_OUT_COOKIE = "archlab_signed_out"


def _signed_out(req: Request) -> Response:
    """SSO off: back to the login form, as before. SSO on: /login would sign straight back in from the
    Access JWT, so land on a page that does not, and mark the browser so /login waits for an explicit
    "sign in again"."""
    if not access.enabled():
        r = RedirectResponse("/login", 303)
    else:
        r = RedirectResponse("/signed-out", 303)
        r.set_cookie(SIGNED_OUT_COOKIE, "1", httponly=True, secure=_secure(req), samesite="lax", max_age=7 * 86400)
    r.delete_cookie(auth.COOKIE)
    return r


@app.get("/signed-out")
def signed_out_page(req: Request):
    sso = access.enabled()
    links = ('<p><a class="btn" href="/login?sso=1">Sign in again</a></p>'
             '<p class="small">On a shared device, also <a href="/cdn-cgi/access/logout">end the Cloudflare Access '
             'session</a>.</p>') if sso else '<p><a class="btn" href="/login">Sign in again</a></p>'
    return page("Signed out · ArchLab Studio", f'<h1>Signed out</h1><div class="card narrow">{links}</div>')


@app.post("/logout")
def logout(req: Request, csrf: str = Form("")):
    u = need(req, "session")
    if not csrf_ok(req, u, csrf):
        raise HTTPException(403)
    auth.logout(u["_session"])
    return _signed_out(req)


@app.post("/logout-all")
def logout_all(req: Request, csrf: str = Form("")):
    u = need(req, "session")
    if not csrf_ok(req, u, csrf):
        raise HTTPException(403)
    need_fresh(req, u, "/logout")
    n = auth.revoke_sessions(u["id"])
    db.event(None, "audit", f"all sessions revoked by {u['email']} ({n})", actor=f"user:{u['email']}")
    return _signed_out(req)


@app.get("/stepup")
def stepup_form(req: Request, next: str = "/", err: str = ""):  # noqa: A002
    u = need(req, "session")
    if not u.get("totp_secret"):
        return page("Verification needed · ArchLab Studio", """<h1>Verification needed</h1><div class="card narrow">
<p>This action needs a code from an authenticator app, and this account has none enrolled. The operator can
enrol one (<code>python -m studio.main totp-enroll EMAIL</code>).</p></div>""", u, status_code=403)
    msg = '<p class="small err">That code was not accepted.</p>' if err else ""
    return page("Verification code · ArchLab Studio", f"""<h1>Confirm it is you</h1>{msg}
<form method="post" action="/stepup" class="card narrow">{csrf_field(u)}<input type="hidden" name="next" value="{esc(_safe_next(next))}">
<p class="small">Spending GPU money, publishing and signing out everywhere need a fresh code (valid {STEPUP_MINUTES} minutes).</p>
<label>6-digit code from your authenticator app</label>
<input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus>
<p><button>Verify</button></p></form>""", u)


@app.post("/stepup")
def stepup(req: Request, code: str = Form(...), csrf: str = Form(""), next: str = Form("/")):  # noqa: A002
    u = need(req, "session")
    if not csrf_ok(req, u, csrf):
        raise HTTPException(403)
    nxt = _safe_next(next)
    if not auth.stepup(u["_session"], code, client_ip(req)):
        return RedirectResponse("/stepup?" + urlencode({"next": nxt, "err": "1"}), 303)
    return RedirectResponse(nxt, 303)


# --- projects --------------------------------------------------------------------------------------------

def _stages(p: dict) -> str:
    cur = workflow.STAGES.index(p["stage"]) if p["stage"] in workflow.STAGES else 0
    out = []
    for i, s in enumerate(workflow.STAGES):
        cls = "done" if i < cur or p["status"] == "done" else ("cur" if i == cur else "")
        out.append(f'<span class="{cls}">{s}</span>')
    return f'<div class="stages">{"".join(out)}</div>'


def _chip(v: str | None, status: str, qualifier: str | None = None) -> str:
    if v:
        out = f'<span class="chip {esc(v)}">{esc(v.replace("_", " ").title())}</span>'
        if qualifier:
            out += f'<span class="chip CONTESTED">{esc(qualifier.title())}</span>'
        return out
    return f'<span class="chip INCONCLUSIVE">{esc(status.replace("_", " "))}</span>'


def allowed_modes() -> list[str]:
    root = workflow.ROOT / "fixtures"
    modes = ["normal"]
    modes += [f"fixture:{d.name}" for d in sorted(root.iterdir()) if (d / "plan.json").exists()]
    modes += [f"replay:{d.name}" for d in sorted((root / "replay").iterdir()) if (d / "replay.json").exists()]
    return modes


def mode_opts(selected: str = "normal") -> str:
    label = {"normal": "Normal research"}
    return "".join(f'<option value="{esc(m)}"{" selected" if m == selected else ""}>{esc(label.get(m, m))}</option>'
                   for m in allowed_modes())


def family_choice_html(cands: list[dict], decision: str = "", reason: str = "") -> str:
    """The H6 decision block: link to one similar project's family, or declare the claim unrelated."""
    opts = "".join(
        f'<label><input type="radio" name="family_decision" value="same:{esc(c["id"])}"'
        f'{" checked" if decision == "same:" + c["id"] else ""} required> Same family as '
        f'<a href="/p/{esc(c["id"])}">{esc(c["id"])}</a>: {esc(c["title"])} '
        f'<span class="small">(similarity {c["score"]:.2f}{" · " + esc(c["verdict"]) if c.get("verdict") else ""})</span></label>'
        for c in cands)
    return f"""<div class="card gate cands"><h2 class="mt0">Similar earlier projects</h2>
<p class="small">This hypothesis resembles earlier work. Link it to that family, or say why it is unrelated.
The decision is recorded in the audit log.</p>{opts}
<label><input type="radio" name="family_decision" value="unrelated"{" checked" if decision == "unrelated" else ""} required> Unrelated</label>
<label>Why it is unrelated (at least 20 characters)</label><textarea name="unrelated_reason" maxlength="2000">{esc(reason)}</textarea></div>"""


def files_field(staged: list[str] | None = None, token: str = "") -> str:
    if staged:
        names = "".join(f"<li>{esc(n)}</li>" for n in staged)
        return (f'<label>Attached files</label><input type="hidden" name="upload_token" value="{esc(token)}">'
                f'<ul class="files">{names}</ul><p class="small">Kept from your first submission.</p>')
    return (f'<label>Attach files (optional)</label><input type="file" name="files" multiple accept="{attachments.ACCEPT}">'
            f'<p class="small">Zip, PDF, Word, Excel, PowerPoint, CSV, JSON, text, code or images. Up to '
            f'{attachments.MAX_FILES} files, {attachments.MAX_FILE_BYTES // 2**20} MB each, '
            f'{attachments.MAX_TOTAL_BYTES // 2**20} MB in total. Files are hashed into the pre-registration seal; '
            f'the agents read their text. The code builder sees only data and code files, never documents.</p>')


def create_form(u: dict, hypothesis: str = "", visibility: str = "private", gpu_budget: float = 100,
                mode: str = "normal", cands: list[dict] | None = None, decision: str = "", reason: str = "",
                staged: list[str] | None = None, upload_token: str = "") -> str:
    vis = "".join(f'<option value="{v}"{" selected" if v == visibility else ""}>{t}</option>' for v, t in
                  (("private", "Private"), ("public", "Public (publishable after your approval)")))
    return f"""<form method="post" action="/projects" class="card" enctype="multipart/form-data">{csrf_field(u)}
<label>Hypothesis</label><textarea name="hypothesis" required placeholder="State what you believe and why. The studio frames it into a falsifiable claim, checks prior work, pre-registers a test and asks you before spending on compute.">{esc(hypothesis)}</textarea>
<div class="grid"><div><label>Visibility</label><select name="visibility">{vis}</select></div>
<div><label>GPU budget for this project (USD)</label><input name="gpu_budget" type="number" value="{esc(gpu_budget)}" min="0" max="2200"></div></div>
<label>Mode</label><select name="mode">{mode_opts(mode)}</select>
{files_field(staged, upload_token)}
{family_choice_html(cands, decision, reason) if cands else ''}
<p><button>Start research</button></p></form>"""


@app.get("/")
def home(req: Request):
    u = need(req)
    rows = db.q("SELECT * FROM studio.projects ORDER BY created_at DESC LIMIT 200")
    rows = [p for p in rows if auth.can(u, p, "view")]
    spend = {"llm": db.month_spend("llm"), "gpu": db.month_spend("gpu")}
    items = "".join(
        f'<div class="post"><p class="meta">{_chip(p["verdict"], p["status"])}{esc(p["stage"])} · {esc(p["visibility"])} · '
        f'{p["created_at"]:%d %b %H:%M}</p><h2><a href="/p/{esc(p["id"])}">{esc(p["title"])}</a></h2>'
        f'<p class="small">{esc(p["hypothesis"][:240])}</p></div>' for p in rows)
    return page("ArchLab Studio", f"""<h1>Hypotheses</h1>
<p class="small">This month: model calls ${spend['llm']:.2f} of ${S.month_llm_cap_usd:.0f} · GPU ${spend['gpu']:.2f} of ${S.month_gpu_cap_usd:.0f}</p>
{create_form(u)}{items or '<p class="small">No projects yet.</p>'}""", u)


def new_project(owner_id: int, hypothesis: str, visibility: str, gpu_budget: float, mode: str = "normal",
                parent_id: str | None = None, title: str | None = None, family_note: dict | None = None,
                files: list[tuple[str, bytes]] | None = None) -> str:
    pid = f"p{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3)}"
    fam = db.q1("SELECT family_id FROM studio.projects WHERE id=%s", parent_id)["family_id"] if parent_id else f"f-{pid}"
    db.q("""INSERT INTO studio.projects(id, title, hypothesis, visibility, mode, family_id, parent_id, owner_id, gpu_budget_usd)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
         pid, title or hypothesis[:80], hypothesis, visibility, mode, fam, parent_id, owner_id, gpu_budget)
    db.event(pid, "audit", "project created", actor=f"user:{owner_id}", data={"mode": mode})
    if family_note:
        db.event(pid, "audit", f"family decision: {family_note.get('decision')}", actor=f"user:{owner_id}", data=family_note)
    if files:  # stored + hashed BEFORE the workflow starts, so the framer sees them and seal-1 pins them
        idx = attachments.store(pid, files)
        db.event(pid, "audit", f"{len(idx)} file(s) attached: " + ", ".join(x["name"] for x in idx),
                 actor=f"user:{owner_id}", data={"inputs": [{k: x[k] for k in ("name", "sha256", "bytes", "text_status")}
                                                             for x in idx]})
    workflow.start(pid)
    return pid


def family_candidates(hypothesis: str) -> list[dict]:
    rows = db.q("SELECT id, title, hypothesis, family_id, verdict FROM studio.projects ORDER BY created_at DESC")
    return family.candidates(hypothesis, rows)


def _read_capped(f: UploadFile) -> bytes:
    data = f.file.read(attachments.MAX_FILE_BYTES + 1)
    if len(data) > attachments.MAX_FILE_BYTES:
        raise attachments.UploadError(f"{f.filename} is larger than {attachments.MAX_FILE_BYTES // 2**20} MB")
    return data


@app.post("/projects")
def create(req: Request, hypothesis: str = Form(...), visibility: str = Form("private"), gpu_budget: float = Form(100),
           csrf: str = Form(""), mode: str = Form("normal"), family_decision: str = Form(""),
           unrelated_reason: str = Form(""), files: list[UploadFile] = File(default=[]),
           upload_token: str = Form("")):
    u = need(req, "operate")
    if not csrf_ok(req, u, csrf) or u["role"] != "owner":
        raise HTTPException(403)
    try:
        if upload_token:
            uploads = attachments.unstage(u["id"], upload_token)
        else:
            uploads = attachments.validate([(f.filename or "", _read_capped(f)) for f in files if f.filename])
    except attachments.UploadError as e:
        raise HTTPException(400, str(e)) from e
    hypothesis = hypothesis.strip()
    if visibility not in ("private", "public") or not 20 <= len(hypothesis) <= 8000:
        raise HTTPException(400, "hypothesis must be 20-8000 characters")
    if mode not in allowed_modes():
        raise HTTPException(400, "unknown mode")
    budget = max(0.0, min(gpu_budget, S.month_gpu_cap_usd))
    cands = family_candidates(hypothesis)  # always recomputed server-side; the form only carries the choice
    similar = [{"id": c["id"], "score": c["score"]} for c in cands]
    reason = unrelated_reason.strip()
    parent, note, problem = None, None, ""
    if family_decision.startswith("same:"):
        parent = family_decision[5:]
        pp = db.project(parent)
        if not pp or not auth.can(u, pp, "view"):
            raise HTTPException(400, "unknown parent project")
        note = {"similar": similar, "decision": "same_family", "parent_id": parent}
    elif family_decision == "unrelated":
        if not 20 <= len(reason) <= 2000:
            problem = "Give a reason of at least 20 characters for treating this as unrelated."
        else:
            note = {"similar": similar, "decision": "unrelated", "reason": reason}
    elif family_decision:
        raise HTTPException(400, "unknown family decision")
    if cands and note is None:
        msg = f'<p class="err">{esc(problem)}</p>' if problem else ""
        if uploads and not upload_token:
            upload_token = attachments.stage(u["id"], uploads)
        form = create_form(u, hypothesis, visibility, budget, mode, cands, family_decision, reason,
                           staged=[n for n, _ in uploads], upload_token=upload_token if uploads else "")
        return page("Similar projects · ArchLab Studio", f"""<h1>Is this a new claim?</h1>{msg}
{form}""", u, status_code=409)
    pid = new_project(u["id"], hypothesis, visibility, budget, mode=mode, parent_id=parent, family_note=note,
                      files=uploads or None)
    return RedirectResponse(f"/p/{pid}", 303)


ART_ORDER = ["REPORT.md", "frame.json", "prior-work.json", "plan.json", "plan-review.json", "findings.json",
             "recommendation.json", "family-check.json",
             "decision.py", "checks-summary.json", "decision.json", "attack-summary.json", "attack-a.json", "attack-b.json"]


def load_json_artefact(pid: str, name: str) -> dict | None:
    data = objstore.load_artefact(pid, name)
    if data is None:
        return None
    try:
        out = json.loads(data)
    except ValueError:
        return {"_unreadable": True}
    return out if isinstance(out, dict) else {"_unreadable": True}


def review_html(plan_review: dict | None, family_check: dict | None) -> str:
    """GATE card findings (M7 pre-seal plan review, H6 family check). Everything is escaped."""
    parts = []
    if plan_review is not None:
        fs = [f for f in (plan_review.get("findings") or []) if isinstance(f, dict)]
        items = "".join(f'<li><span class="sev">{esc(f.get("severity"))}</span><b>{esc(f.get("title"))}</b>'
                        f'<br><span class="small">{esc(f.get("explanation"))}</span></li>' for f in fs)
        overall = "plan-review.json is unreadable" if plan_review.get("_unreadable") else plan_review.get("overall")
        parts.append(f'<h3>Plan review</h3><p>{esc(overall)}</p><ul class="review">{items or "<li>No findings.</li>"}</ul>')
    if family_check is not None:
        ds = [d for d in (family_check.get("possible_duplicates") or []) if isinstance(d, dict)]
        items = "".join(f'<li><a href="/p/{esc(d.get("id"))}">{esc(d.get("id"))}</a> {esc(d.get("title"))}'
                        f'<br><span class="small">{esc(d.get("reason"))}</span></li>' for d in ds)
        head = "family-check.json is unreadable" if family_check.get("_unreadable") else (
            "Possible duplicates of earlier projects:" if ds else "No likely duplicates found.")
        parts.append(f'<h3>Family check</h3><p>{esc(head)}</p><ul class="review">{items}</ul>')
    return "".join(parts)


GATE_NOTE_MAX = 4000
LEDGER_ORDER = {"open": 0, "fixed": 1, "rebuttal_accepted": 2}


def load_json_list(pid: str, name: str) -> list | None:
    data = objstore.load_artefact(pid, name)
    try:
        out = json.loads(data) if data is not None else None
    except ValueError:
        return None
    return out if isinstance(out, list) else None


def gate_state(pid: str, arts: dict | None = None) -> dict:
    """The design round the gate is about (latest design/plan-rN.json), its plan and artefact names."""
    if arts is None:
        arts = {a["name"]: a for a in db.q("SELECT name, sha256, bytes FROM studio.artefacts WHERE project_id=%s", pid)}
    rnds = [int(m.group(1)) for n in arts if (m := re.fullmatch(r"design/plan-r(\d+)\.json", n))]
    rnd = max(rnds) if rnds else None
    names = ({"plan": f"design/plan-r{rnd}.json", "review": f"design/plan-review-r{rnd}.json",
              "findings": f"design/findings-r{rnd}.json", "rec": f"design/recommendation-r{rnd}.json"} if rnds else
             {"plan": "plan.json", "review": "plan-review.json", "findings": "findings.json", "rec": "recommendation.json"})
    plan = load_json_artefact(pid, names["plan"]) if names["plan"] in arts else None
    return {"round": rnd, "plan": plan, "names": names, "arts": arts}


def gpu_max(plan: dict | None) -> float | None:
    """Reserved GPU spend of a plan, or None if it cannot be read (callers treat None as GPU spend)."""
    try:
        return float(((plan or {}).get("estimate") or {})["gpu_usd_max"])
    except (KeyError, TypeError, ValueError):
        return None


def ledger_html(ledger: list | None) -> str:
    if not ledger:
        return ""
    rows = sorted((f for f in ledger if isinstance(f, dict)),
                  key=lambda f: (LEDGER_ORDER.get(f.get("status"), 3), str(f.get("id"))))
    body = "".join(f'<li><span class="sev">{esc(f.get("status"))}</span><span class="sev">{esc(f.get("severity"))}</span>'
                   f'<b>{esc(f.get("id"))} {esc(f.get("title"))}</b>'
                   + (f' <span class="small">(open {esc(f.get("rounds_open"))} rounds)</span>'
                      if f.get("status") == "open" and int(f.get("rounds_open") or 1) > 1 else "")
                   + f'<br><span class="small">{esc(str(f.get("explanation") or "")[:600])}</span></li>' for f in rows)
    counts = {s: sum(1 for f in rows if f.get("status") == s) for s in LEDGER_ORDER}
    return (f'<h3>Findings ledger</h3><p class="small">{counts["open"]} open · {counts["fixed"]} fixed · '
            f'{counts["rebuttal_accepted"]} rebutted (accepted)</p><ul class="review">{body}</ul>')


def recommendation_html(pid: str, rec: dict | None, row: dict | None, rnd, u: dict, fixed: bool) -> str:
    if rec is None:
        return '<h3>Advisor</h3><p class="small">No recommendation for this design round.</p>'
    action = rec.get("action") if rec.get("action") in ("approve", "revise", "reject") else None
    out = f'<h3>Advisor recommends: {esc(action.upper() if action else "no recommendation")}</h3>'
    out += f'<p>{esc(rec.get("rationale"))}</p>' if rec.get("rationale") else ""
    if action == "revise" and rec.get("revise_note"):
        out += f'<p class="small"><b>Proposed change:</b> {esc(rec.get("revise_note"))}</p>'
    if rec.get("clamped"):
        out += f'<p class="small">{esc(rec.get("clamped"))}</p>'
    if action and row and rnd is not None and not (fixed and action == "revise"):
        out += (f'<form method="post" action="/p/{esc(pid)}/gate">{csrf_field(u)}'
                f'<input type="hidden" name="decision" value="{esc(action)}"><input type="hidden" name="round" value="{esc(rnd)}">'
                f'<input type="hidden" name="rec_sha" value="{esc(row["sha256"])}">'
                f'<p><button class="ghost">Do this: {esc(action)}</button></p></form>')
    return out


def final_record(pid: str) -> dict | None:
    return site.final_or_none(pid)


def resolution_exists(pid: str) -> bool:
    return bool(db.q1("SELECT 1 FROM studio.resolutions WHERE project_id=%s AND kind=%s", pid, "resolution"))


def contested_unresolved(rec: dict | None, pid: str) -> bool:
    return bool(rec) and rec.get("qualifier") == "CONTESTED" and not resolution_exists(pid)


@app.get("/p/{pid}")
def project_page(req: Request, pid: str):
    u = need(req)
    p = db.project(pid)
    if not p or not auth.can(u, p, "view"):
        raise HTTPException(404)
    ev = db.q("SELECT * FROM studio.events WHERE project_id=%s ORDER BY id", pid)
    tl = "".join(f'<li class="{esc(e["kind"])}"><span class="k">{e["at"]:%H:%M:%S}</span> <b>{esc(e["stage"] or "")}</b> '
                 f'{esc(e["message"])}</li>' for e in ev)
    arts = {a["name"]: a for a in db.q("SELECT name, sha256, bytes FROM studio.artefacts WHERE project_id=%s", pid)}
    gate = ""
    if p["status"] == "waiting_gate" and auth.can(u, p, "approve"):
        gs = gate_state(pid, arts)
        rev = gs["names"]["review"]
        plan = gs["plan"] or {}
        preds = "".join(f"<li>{esc(x.get('statement') or x)} <span class='small'>({esc(x['metric'])} {esc(x['aggregate'])} "
                        f"{esc(x['op'])} {esc(x['threshold'])})</span></li>" for x in plan.get("predictions", [])
                        if isinstance(x, dict))
        est = plan.get("estimate", {}) if isinstance(plan.get("estimate"), dict) else {}
        reviews = ("" if rev in arts else '<p class="small"><b>No plan review was saved for this design round.</b></p>') + review_html(
                              load_json_artefact(pid, rev) if rev in arts else None,
                              load_json_artefact(pid, "family-check.json") if "family-check.json" in arts else None)
        fixed = p["mode"].startswith(("fixture:", "replay:"))
        ledger = load_json_list(pid, gs["names"]["findings"]) if gs["names"]["findings"] in arts else None
        rec_row = arts.get(gs["names"]["rec"])
        rec = load_json_artefact(pid, gs["names"]["rec"]) if rec_row else None
        why = next((e["data"].get("stop_reason") for e in reversed(ev) if e.get("kind") == "gate"
                    and isinstance(e.get("data"), dict) and e["data"].get("stop_reason")), "")
        rnd_field = f'<input type="hidden" name="round" value="{esc(gs["round"])}">' if gs["round"] is not None else ""
        gpu = gpu_max(plan)
        stepup_note = ('<p class="small">Approving GPU spend asks for a fresh authenticator code.</p>'
                       if stepup_required() and (gpu is None or gpu > 0) else "")
        gate = f"""<div class="card gate"><h2 class="mt0">Approve compute?</h2>
<p>{esc(plan.get('summary'))}</p><p><b>Sealed predictions</b> (all must hold for SUPPORTED):</p><ul>{preds}</ul>
<p class="small">{esc(plan.get('n_seeds'))} seeds on {esc(est.get('pool'))} · est. GPU {esc(est.get('gpu_hours'))} h ≈ ${esc(est.get('gpu_usd'))}
 (reserved at most ${esc(est.get('gpu_usd_max'))}) · project GPU budget ${esc(p['gpu_budget_usd'])}</p>
{f'<p class="small">Design loop stopped: {esc(why)}</p>' if why else ''}
{recommendation_html(pid, rec, rec_row, gs["round"], u, fixed)}{ledger_html(ledger)}{reviews}{stepup_note}
<form method="post" action="/p/{esc(pid)}/gate">{csrf_field(u)}{rnd_field}
<label>Note (required for Revise: what to change)</label><textarea name="note" maxlength="{GATE_NOTE_MAX}"></textarea>
<p class="row"><button name="decision" value="approve">Approve and seal</button>
{"" if fixed else '<button name="decision" value="revise">Revise design</button>'}
<button class="danger" name="decision" value="reject">Reject</button></p></form></div>"""
    if p["status"] == "paused" and auth.can(u, p, "approve"):
        gate += f"""<div class="card gate"><h2 class="mt0">Paused: model unavailable</h2>
<p>The model gateway failed repeatedly, so this project is waiting rather than failing. Nothing is lost.
Resume once the gateway is healthy; it continues from the step that stopped.</p>
<form method="post" action="/p/{esc(pid)}/resume" class="row">{csrf_field(u)}<button>Resume</button></form></div>"""
    rec = final_record(pid)
    contested = ""
    if rec and rec.get("qualifier") == "CONTESTED":
        if resolution_exists(pid):
            contested = '<div class="card gate"><p class="mt0"><b>Contested.</b> A resolution has been recorded.</p></div>'
        elif u["role"] == "owner" and u["_via"] == "session":
            contested = f"""<div class="card gate"><h2 class="mt0">Contested verdict</h2>
<p>A reviewer contested this result. Record how you resolved it before it can be published; the note goes to the ledger.</p>
<form method="post" action="/p/{esc(pid)}/resolve">{csrf_field(u)}
<label>Resolution (20-2000 characters)</label><textarea name="note" required minlength="20" maxlength="2000"></textarea>
<p><button>Record resolution</button></p></form></div>"""
        else:
            contested = '<div class="card gate"><p class="mt0"><b>Contested.</b> No resolution recorded yet.</p></div>'
    report = ""
    if "REPORT.md" in arts:
        report = f'<div class="report">{site.render_md(objstore.load_artefact(pid, "REPORT.md").decode())}</div>'
    links = "".join(f'<li><a href="/p/{esc(pid)}/a/{esc(n)}">{esc(n)}</a> <span class="small">{arts[n]["bytes"]:,} B · {esc(arts[n]["sha256"][:12])}</span></li>'
                    for n in ART_ORDER + sorted(set(arts) - set(ART_ORDER)) if n in arts)
    seals = db.q("SELECT stage, commitment, ledger_commit FROM studio.seals WHERE project_id=%s ORDER BY stage", pid)
    seal_rows = "".join(f'<li><b>{esc(s["stage"])}</b> <code>{esc(s["commitment"][:20])}…</code> '
                        f'<a href="https://github.com/{S.ledger_repo}/commit/{esc(s["ledger_commit"])}">ledger</a></li>' for s in seals)
    spend = f'model ${db.project_spend(pid, "llm"):.2f} · GPU ${db.project_spend(pid, "gpu"):.2f}'
    pub = ""
    if p["visibility"] == "public" and db.q1("SELECT 1 FROM studio.posts WHERE project_id=%s", pid):
        pub = '<p><a class="btn" href="/posts">Review publication</a></p>'
    verdict = rec.get("verdict") if rec else p["verdict"]
    chip = _chip(verdict, p["status"], rec.get("qualifier") if rec else None)
    return page(f"{p['title']} · ArchLab Studio", f"""<p class="meta">{chip}{esc(p['id'])} · {esc(p['visibility'])} · {esc(p['mode'])} · {spend}</p>
<h1>{esc(p['title'])}</h1><p class="small">{esc(p['hypothesis'])}</p>{inputs_html(pid, arts)}{_stages(p)}{gate}{contested}{pub}{report}
<h2>Seals</h2><ul class="small">{seal_rows or '<li>none yet</li>'}</ul>
<h2>Artefacts</h2><ul class="small">{links or '<li>none yet</li>'}</ul>
<h2>Timeline</h2><ul class="tl">{tl}</ul>""", u, script=RELOAD_JS if p["status"] == "running" else "")


def inputs_html(pid: str, arts: dict) -> str:
    names = sorted(n for n in arts if n.startswith("inputs/") and n != attachments.INDEX and f"{n[:-4]}" not in arts)
    if not names:
        return ""
    items = "".join(f'<li><a href="/p/{esc(pid)}/a/{esc(n)}">{esc(n[7:])}</a> {arts[n]["bytes"]:,} B'
                    + (f' · <a href="/p/{esc(pid)}/a/{esc(n)}.txt">text</a>' if f"{n}.txt" in arts else "") + "</li>"
                    for n in names)
    return f'<p class="small mt0"><b>Attached files</b></p><ul class="files">{items}</ul>'


@app.get("/p/{pid}/a/{name:path}")
def artefact(req: Request, pid: str, name: str):
    u = need(req)
    p = db.project(pid)
    if not p or not auth.can(u, p, "view"):
        raise HTTPException(404)
    data = objstore.load_artefact(pid, name)
    if data is None:
        raise HTTPException(404)
    text_like = name.endswith((".json", ".md", ".py", ".txt"))
    return Response(data, media_type="text/plain; charset=utf-8" if text_like else "application/octet-stream",
                    headers={"Content-Disposition": f'inline; filename="{name.rsplit("/", 1)[-1]}"',
                             "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox"})


@app.post("/p/{pid}/gate")
def gate(req: Request, pid: str, decision: str = Form(...), note: str = Form(""), csrf: str = Form(""),
         round: str = Form(""), rec_sha: str = Form("")):  # noqa: A002 - form field name
    u = need(req, "operate")
    p = db.project(pid)
    if not p or not auth.can(u, p, "approve") or not csrf_ok(req, u, csrf):
        raise HTTPException(403)
    if p["status"] != "waiting_gate" or decision not in ("approve", "revise", "reject"):
        raise HTTPException(409)
    gs = gate_state(pid)
    rnd = gs["round"]
    if round.strip():  # the form names the round it was rendered for; a stale form is refused
        try:
            given = int(round)
        except ValueError:
            raise HTTPException(400, "bad round") from None
        if rnd is not None and given != rnd:
            raise HTTPException(409, f"this decision is for design round {given}; the gate is now at round {rnd}. Reload.")
    if rec_sha:  # "Do this": the note comes from the saved recommendation, never from the form
        row = gs["arts"].get(gs["names"]["rec"])
        if not row or not rec_sha.isascii() or not secrets.compare_digest(str(row["sha256"]), rec_sha):
            raise HTTPException(409, "the recommendation changed since this page was loaded. Reload.")
        rec = load_json_artefact(pid, gs["names"]["rec"]) or {}
        if rec.get("action") != decision:
            raise HTTPException(409, "the recommendation does not say that. Reload.")
        note = (rec.get("revise_note") or "") if decision == "revise" else f"Followed the advisor's recommendation (design round {rnd})."
    if decision == "revise" and len(note.strip()) < 10:
        raise HTTPException(400, "Revise needs a note saying what to change")
    if decision == "approve":
        gpu = gpu_max(gs["plan"])
        if gpu is None or gpu > 0:
            if u["_via"] == "bearer":  # owner decision 2026-11-16: tokens never approve GPU spend
                raise HTTPException(403, "API tokens cannot approve a design with GPU spend; approve it in the browser.")
            need_fresh(req, u, f"/p/{pid}")
    # atomic: of two concurrent submissions only one sends; a failed send puts the gate back
    if not db.q1("UPDATE studio.projects SET status='running', updated_at=now() WHERE id=%s AND status='waiting_gate' "
                 "RETURNING id", pid):
        raise HTTPException(409)
    try:
        workflow.send_gate(pid, decision, f"user:{u['email']}", note[:GATE_NOTE_MAX], rnd)
    except Exception:
        db.set_project(pid, status="waiting_gate")
        raise
    return RedirectResponse(f"/p/{pid}", 303)


@app.post("/p/{pid}/resume")
def resume(req: Request, pid: str, csrf: str = Form("")):
    u = need(req, "operate")
    p = db.project(pid)
    if not p or not auth.can(u, p, "approve") or not csrf_ok(req, u, csrf):
        raise HTTPException(403)
    # atomic: of two concurrent Resume clicks only one sends (a stray queued message would silently
    # satisfy the NEXT park); a failed send puts the button back
    if p["status"] != "paused" or not db.q1(
            "UPDATE studio.projects SET status='running' WHERE id=%s AND status='paused' RETURNING id", pid):
        raise HTTPException(409)
    try:
        workflow.send_resume(pid, f"user:{u['email']}")
    except Exception:
        db.set_project(pid, status="paused")
        raise
    return RedirectResponse(f"/p/{pid}", 303)


def _owner_session(req: Request, csrf: str) -> dict:
    u = need(req, "session")
    if u["role"] != "owner" or not csrf_ok(req, u, csrf):
        raise HTTPException(403)
    return u


@app.post("/p/{pid}/resolve")
def resolve(req: Request, pid: str, note: str = Form(...), csrf: str = Form("")):
    u = _owner_session(req, csrf)
    if not db.project(pid):
        raise HTTPException(404)
    need_fresh(req, u, f"/p/{pid}")
    note = note.strip()
    if not 20 <= len(note) <= 2000:
        raise HTTPException(400, "the resolution note must be 20-2000 characters")
    rec = final_record(pid)
    if not rec or rec.get("qualifier") != "CONTESTED":
        raise HTTPException(409, "this verdict is not contested")
    if resolution_exists(pid):
        raise HTTPException(409, "a resolution is already recorded")
    sha = integrity.record_resolution(pid, note, f"user:{u['email']}")
    db.event(pid, "audit", "contested verdict resolved", actor=f"user:{u['email']}", data={"ledger_sha": sha})
    return RedirectResponse(f"/p/{pid}", 303)


# --- publication -----------------------------------------------------------------------------------------

@app.get("/posts")
def posts(req: Request):
    u = need(req)
    rows = db.q("""SELECT po.*, p.verdict, p.owner_id FROM studio.posts po JOIN studio.projects p ON p.id=po.project_id
                   ORDER BY po.updated_at DESC""")
    rows = [r for r in rows if auth.can(u, {"id": r["project_id"], "owner_id": r["owner_id"]}, "view")]
    owner = u["role"] == "owner" and u["_via"] == "session"
    items = []
    for r in rows:
        pid = r["project_id"]
        rec = final_record(pid)
        action = ""
        if owner and r["status"] == "draft":
            if not rec:
                action = '<p class="small">Waiting for the final verdict record; it cannot be published yet.</p>'
            elif contested_unresolved(rec, pid):
                action = (f'<p class="small err">Contested verdict: <a href="/p/{esc(pid)}">record a resolution</a> '
                          'before publishing.</p>')
            else:
                action = (f'<form method="post" action="/posts/{esc(pid)}/approve">{csrf_field(u)}'
                          '<button>Approve and publish</button></form>')
        elif owner and r["status"] in ("approved", "published"):
            action = (f'<form method="post" action="/posts/{esc(pid)}/retract" class="row">{csrf_field(u)}'
                      '<input name="reason" required minlength="20" maxlength="2000" placeholder="Reason for retraction (20+ characters)" class="grow">'
                      '<button class="danger">Retract</button></form>')
        chip = _chip(rec.get("verdict") if rec else r["verdict"], r["status"], rec.get("qualifier") if rec else None)
        items.append(f"""<div class="post"><p class="meta">{chip}{esc(r['status'])}</p>
<h2><a href="/p/{esc(pid)}">{esc(r['title'])}</a></h2><p>{esc(r['summary'])}</p>{action}</div>""")
    return page("Publishing · ArchLab Studio", f"""<h1>Publishing</h1><p class="small">Only public projects produce drafts.
Nothing reaches <a href="{S.site_url}">{esc(S.site_url)}</a> without your approval.</p>{''.join(items) or '<p class="small">No drafts.</p>'}""", u)


@app.post("/posts/{pid}/approve")
def approve_post(req: Request, pid: str, csrf: str = Form("")):
    u = _owner_session(req, csrf)
    po = db.q1("SELECT status FROM studio.posts WHERE project_id=%s", pid)
    if not po:
        raise HTTPException(404)
    need_fresh(req, u, "/posts")
    if po["status"] != "draft":
        raise HTTPException(409, f"post is {po['status']}")
    rec = final_record(pid)
    if not rec:
        raise HTTPException(409, "no final verdict record yet")
    if contested_unresolved(rec, pid):
        raise HTTPException(409, "contested verdict: record a resolution first")
    # C1.4: reveal salts, seal docs, results and decision BEFORE the post can reach the site
    try:
        sha = integrity.reveal_project(pid, actor=f"user:{u['email']}")
    except integrity.IntegrityError as e:
        raise HTTPException(409, str(e)) from e
    db.event(pid, "audit", "project revealed on the ledger", actor=f"user:{u['email']}", data={"ledger_sha": sha})
    db.q("UPDATE studio.posts SET status='approved', approved_by=%s, updated_at=now() WHERE project_id=%s", u["email"], pid)
    db.event(pid, "audit", "publication approved", actor=f"user:{u['email']}")
    url = site.publish_all()
    db.event(pid, "info", f"published to {S.site_url} ({url})")
    return RedirectResponse("/posts", 303)


@app.post("/posts/{pid}/retract")
def retract_post(req: Request, pid: str, reason: str = Form(...), csrf: str = Form("")):
    u = _owner_session(req, csrf)
    po = db.q1("SELECT status FROM studio.posts WHERE project_id=%s", pid)
    if not po:
        raise HTTPException(404)
    need_fresh(req, u, "/posts")
    if po["status"] not in ("approved", "published"):
        raise HTTPException(409, f"post is {po['status']}")
    reason = reason.strip()
    if not 20 <= len(reason) <= 2000:
        raise HTTPException(400, "the retraction reason must be 20-2000 characters")
    sha = integrity.retract(pid, reason, f"user:{u['email']}")
    db.q("UPDATE studio.posts SET status='retracted', updated_at=now() WHERE project_id=%s", pid)
    db.event(pid, "audit", "publication retracted", actor=f"user:{u['email']}", data={"ledger_sha": sha, "reason": reason})
    url = site.publish_all()
    db.event(pid, "info", f"site republished without the retracted post ({url})")
    return RedirectResponse("/posts", 303)


@app.exception_handler(HTTPException)
def http_exc(req: Request, exc: HTTPException):
    if exc.status_code == 303:
        return RedirectResponse(exc.headers["Location"], 303)
    return page("Error", f"<h1>{exc.status_code}</h1><p>{esc(exc.detail)}</p>", current(req), status_code=exc.status_code)
