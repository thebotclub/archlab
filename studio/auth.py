"""Password login + server-side sessions (hashed tokens), optional TOTP second factor, scoped API tokens
for the operator driver. Owner-only for now; per-project roles exist in studio.project_members for
collaborators later.

Failed logins are throttled per (email, ip) pair and per ip, never per email alone, so a stranger cannot
lock the owner out by guessing at the owner's address (review M1).

CSRF tokens are bound to the server session: HMAC-SHA256(key, sha256(session token)). The key is the
ARCHLAB_CSRF_KEY secret when configured, otherwise sha256(session token) itself (still unforgeable without
the httponly session cookie)."""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from . import db
from .config import S, secret

COOKIE = "archlab_session"
PRELOGIN_COOKIE = "archlab_prelogin"
PRELOGIN_SECONDS = 600
MFA_SECONDS = 300
MFA_MAX_TRIES = 5

# throttle (review M1): failures in the last 15 minutes
THROTTLE_PAIR = 8     # same email from the same ip
THROTTLE_IP = 30      # any email from one ip

API_SCOPES = ("read", "operate")      # operate = create projects + gate decisions (implies read)
API_TOKEN_PREFIX = "alt_"


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


# --- passwords -------------------------------------------------------------------------------------------

def hash_pw(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=2 ** 26)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 15, r=8, p=1, maxmem=2 ** 26)
        return hmac.compare_digest(got.hex(), h)
    except Exception:  # noqa: BLE001
        return False


# Same cost as a real check, so an unknown email takes as long as a wrong password (review L2).
_DUMMY_HASH = "scrypt$" + "00" * 16 + "$" + "00" * 64


def dummy_check(pw: str) -> None:
    check_pw(pw, _DUMMY_HASH)


# --- CSRF ------------------------------------------------------------------------------------------------

def _csrf_key(session_token: str) -> bytes:
    try:
        k = secret("ARCHLAB_CSRF_KEY")
    except RuntimeError:
        k = ""
    return k.encode() if k else hashlib.sha256(session_token.encode()).digest()


def csrf_token(session_token: str | None) -> str:
    if not session_token:
        return ""
    return hmac.new(_csrf_key(session_token), _sha(session_token).encode(), hashlib.sha256).hexdigest()


def csrf_verify(session_token: str | None, given: str | None) -> bool:
    if not session_token or not given:
        return False
    return hmac.compare_digest(csrf_token(session_token), given)


# --- TOTP (RFC 6238: HMAC-SHA1, 30 s, 6 digits, +-1 step) ------------------------------------------------

def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _b32(secret_b32: str) -> bytes:
    s = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = 6, digest=hashlib.sha1) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret_b32: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    return hotp(_b32(secret_b32), int((time.time() if at is None else at) // step), digits)


def totp_match(secret_b32: str, code: str, at: float | None = None, window: int = 1, step: int = 30) -> int | None:
    """Return the matching time step (for replay protection) or None."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return None
    now = int((time.time() if at is None else at) // step)
    key = _b32(secret_b32)
    hit = None
    for c in range(now - window, now + window + 1):
        if hmac.compare_digest(hotp(key, c), code):
            hit = c
    return hit


def otpauth_uri(email: str, secret_b32: str, issuer: str = "ArchLab Studio") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(email)}?secret={secret_b32}&issuer={quote(issuer)}"
            "&algorithm=SHA1&digits=6&period=30")


# --- throttling ------------------------------------------------------------------------------------------

def throttle_decision(pair_failures: int, ip_failures: int) -> bool:
    return pair_failures >= THROTTLE_PAIR or ip_failures >= THROTTLE_IP


def throttled(email: str, ip: str) -> bool:
    r = db.q1("""SELECT count(*) FILTER (WHERE email=%s AND ip=%s) AS pair, count(*) FILTER (WHERE ip=%s) AS ipn
                 FROM studio.login_attempts WHERE NOT ok AND at > now() - interval '15 minutes'""", email, ip, ip)
    return bool(r) and throttle_decision(int(r["pair"] or 0), int(r["ipn"] or 0))


def _attempt(email: str, ip: str, ok: bool) -> None:
    db.q("INSERT INTO studio.login_attempts(email, ip, ok) VALUES (%s,%s,%s)", email, ip, ok)


# --- login -----------------------------------------------------------------------------------------------

def _new_session(u: dict, via: str = "password", stepup: bool = False) -> str:
    """via: 'password' | 'access'. stepup: the login itself verified a TOTP code (counts as a fresh step-up)."""
    tok = secrets.token_urlsafe(32)
    db.q("INSERT INTO studio.sessions(token_hash, user_id, expires_at, via, stepup_at) VALUES (%s,%s,%s,%s,%s)",
         _sha(tok), u["id"], datetime.now(timezone.utc) + timedelta(days=S.session_days), via,
         datetime.now(timezone.utc) if stepup else None)
    db.event(None, "audit", f"login {u['email']}" + (" (Cloudflare Access)" if via == "access" else ""),
             actor=f"user:{u['email']}")
    return tok


def access_session(email: str) -> str | None:
    """A session for a verified Cloudflare Access identity. Only existing users: no auto-provisioning."""
    u = db.q1("SELECT * FROM studio.users WHERE email=%s", (email or "").strip().lower())
    return _new_session(u, via="access") if u else None


def login_step(email: str, pw: str, ip: str) -> tuple[str, str | None]:
    """Password step. Returns ("ok", session token) | ("mfa", challenge token) | ("fail", None)."""
    email = email.strip().lower()
    if throttled(email, ip):
        dummy_check(pw)
        return "fail", None
    u = db.q1("SELECT * FROM studio.users WHERE email=%s", email)
    if u:
        ok = check_pw(pw, u["pw_hash"])
    else:
        dummy_check(pw)
        ok = False
    if not ok:
        _attempt(email, ip, False)
        return "fail", None
    if u.get("totp_secret"):
        ch = secrets.token_urlsafe(32)
        db.q("INSERT INTO studio.mfa_challenges(token_hash, user_id, ip, expires_at) VALUES (%s,%s,%s,%s)",
             _sha(ch), u["id"], ip, datetime.now(timezone.utc) + timedelta(seconds=MFA_SECONDS))
        return "mfa", ch
    _attempt(email, ip, True)
    return "ok", _new_session(u)


def login_totp(challenge: str, code: str, ip: str) -> str | None:
    """Second step: a valid, unexpired challenge plus a fresh TOTP code. Failures count toward throttling."""
    if not challenge:
        return None
    ch = db.q1("""SELECT c.token_hash, c.tries, u.* FROM studio.mfa_challenges c JOIN studio.users u ON u.id=c.user_id
                  WHERE c.token_hash=%s AND c.expires_at > now()""", _sha(challenge))
    if not ch:
        return None
    if throttled(ch["email"], ip) or ch["tries"] >= MFA_MAX_TRIES:
        db.q("DELETE FROM studio.mfa_challenges WHERE token_hash=%s", ch["token_hash"])
        return None
    step = totp_match(ch["totp_secret"], code) if ch.get("totp_secret") else None
    # replay protection: each time step is usable once
    if step is not None and not db.q("""UPDATE studio.users SET totp_last_step=%s
                                        WHERE id=%s AND (totp_last_step IS NULL OR totp_last_step < %s) RETURNING id""",
                                     step, ch["id"], step):
        step = None
    if step is None:
        _attempt(ch["email"], ip, False)
        db.q("UPDATE studio.mfa_challenges SET tries=tries+1 WHERE token_hash=%s", ch["token_hash"])
        return None
    db.q("DELETE FROM studio.mfa_challenges WHERE token_hash=%s", ch["token_hash"])
    _attempt(ch["email"], ip, True)
    return _new_session(ch, stepup=True)


def _totp_once(u: dict, code: str) -> bool:
    """A valid TOTP code whose time step has not been used before (each step is usable once)."""
    step = totp_match(u["totp_secret"], code) if u.get("totp_secret") else None
    return step is not None and bool(db.q("""UPDATE studio.users SET totp_last_step=%s
                                             WHERE id=%s AND (totp_last_step IS NULL OR totp_last_step < %s) RETURNING id""",
                                          step, u["id"], step))


def stepup(session_token: str | None, code: str, ip: str) -> bool:
    """Step-up: re-verify TOTP inside an existing session (same throttling and single-use steps as login)."""
    u = user_for(session_token)
    if not u or not u.get("totp_secret"):
        return False
    if throttled(u["email"], ip):
        return False
    if not _totp_once(u, code):
        _attempt(u["email"], ip, False)
        return False
    db.q("UPDATE studio.sessions SET stepup_at=now() WHERE token_hash=%s", _sha(session_token))
    _attempt(u["email"], ip, True)
    db.event(None, "audit", f"step-up {u['email']}", actor=f"user:{u['email']}")
    return True


def fresh(u: dict, minutes: int = 15, now: datetime | None = None) -> bool:
    """True if this session verified TOTP within the last `minutes`."""
    at = u.get("_stepup_at")
    if not at:
        return False
    now = now or datetime.now(timezone.utc)
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return timedelta(seconds=-30) <= now - at <= timedelta(minutes=minutes)  # small clock skew tolerated


def login(email: str, pw: str, ip: str) -> str | None:
    """Password-only login (kept for callers without a second step): refuses users with TOTP enrolled."""
    kind, tok = login_step(email, pw, ip)
    return tok if kind == "ok" else None


# --- sessions and API tokens -----------------------------------------------------------------------------

def user_for(token: str | None) -> dict | None:
    if not token:
        return None
    return db.q1("""SELECT u.*, s.via AS _sess_via, s.stepup_at AS _stepup_at
                    FROM studio.sessions s JOIN studio.users u ON u.id=s.user_id
                    WHERE s.token_hash=%s AND s.expires_at > now()""", _sha(token))


def user_for_bearer(token: str | None) -> dict | None:
    """Returns the token's user with `_scope` set, or None."""
    if not token or not token.startswith(API_TOKEN_PREFIX):
        return None
    u = db.q1("""SELECT u.*, t.scope AS _scope FROM studio.api_tokens t JOIN studio.users u ON u.id=t.user_id
                 WHERE t.token_hash=%s AND t.revoked_at IS NULL AND t.expires_at > now()""", _sha(token))
    return dict(u) if u else None


def scope_allows(granted: str, needed: str) -> bool:
    return needed == "read" and granted in API_SCOPES or needed == "operate" and granted == "operate"


def logout(token: str | None) -> None:
    if token:
        db.q("DELETE FROM studio.sessions WHERE token_hash=%s", _sha(token))


def revoke_sessions(user_id: int) -> int:
    rows = db.q("DELETE FROM studio.sessions WHERE user_id=%s RETURNING token_hash", user_id)
    db.q("DELETE FROM studio.mfa_challenges WHERE user_id=%s", user_id)
    return len(rows)


def _user(email: str) -> dict:
    u = db.q1("SELECT * FROM studio.users WHERE email=%s", email.strip().lower())
    if not u:
        raise SystemExit(f"no such user: {email}")
    return u


def revoke_sessions_for(email: str, actor: str = "operator") -> int:
    u = _user(email)
    n = revoke_sessions(u["id"])
    db.event(None, "audit", f"sessions revoked for {u['email']} ({n})", actor=actor)
    return n


def enroll_totp(email: str) -> str:
    u = _user(email)
    sec = new_totp_secret()
    db.q("UPDATE studio.users SET totp_secret=%s, totp_last_step=NULL WHERE id=%s", sec, u["id"])
    db.event(None, "audit", f"totp enrolled for {u['email']}", actor="operator")
    return otpauth_uri(u["email"], sec)


def create_api_token(email: str, scope: str, days: int) -> str:
    if scope not in API_SCOPES:
        raise SystemExit(f"scope must be one of {', '.join(API_SCOPES)}")
    if not 1 <= days <= 365:
        raise SystemExit("days must be 1-365")
    u = _user(email)
    tok = API_TOKEN_PREFIX + secrets.token_urlsafe(32)
    db.q("INSERT INTO studio.api_tokens(user_id, token_hash, scope, expires_at) VALUES (%s,%s,%s,%s)",
         u["id"], _sha(tok), scope, datetime.now(timezone.utc) + timedelta(days=days))
    db.event(None, "audit", f"api token issued for {u['email']} scope={scope} days={days}", actor="operator")
    return tok


def can(user: dict, project: dict, action: str) -> bool:
    """action: view | approve | admin"""
    if user["role"] == "owner" or project["owner_id"] == user["id"]:
        return True
    m = db.q1("SELECT role FROM studio.project_members WHERE project_id=%s AND user_id=%s", project["id"], user["id"])
    if not m:
        return False
    return action == "view" or (action == "approve" and m["role"] == "approver")


def ensure_owner(email: str, pw: str) -> None:
    email = email.lower()
    u = db.q1("SELECT id FROM studio.users WHERE email=%s", email)
    if u:
        db.q("UPDATE studio.users SET pw_hash=%s, role='owner' WHERE email=%s", hash_pw(pw), email)
        n = revoke_sessions(u["id"])  # a password change ends every existing session (review M1)
        db.event(None, "audit", f"owner password set for {email}; {n} sessions revoked", actor="operator")
    else:
        db.q("INSERT INTO studio.users(email, pw_hash, role) VALUES (%s,%s,'owner')", email, hash_pw(pw))
