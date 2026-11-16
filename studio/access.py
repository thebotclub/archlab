"""Cloudflare Access as the login (P2, 2026-11-16).

Access sits in front of app.archlab.app and adds a signed JWT to every request it lets through
(header Cf-Access-Jwt-Assertion). verify() checks that JWT against the team's public keys and returns the
email it was issued to, or None. Only the signed JWT is trusted: the unsigned
Cf-Access-Authenticated-User-Email header is never read.

Off unless BOTH ARCHLAB_CF_ACCESS_TEAM_DOMAIN and ARCHLAB_CF_ACCESS_AUD are set: then verify() is always
None and the app behaves exactly as before (password + TOTP)."""
import threading
import time
import urllib.error

import httpx
import jwt

from . import config

S = config.S  # module attribute so tests can swap settings
HEADER = "cf-access-jwt-assertion"
JWKS_LIFESPAN_S = 3600       # refetch the key set after this long
LAST_GOOD_TTL_S = 6 * 3600   # during a key-server outage, keys fetched within this window still verify
REFETCH_MIN_S = 60           # at most one fetch attempt per minute (unknown kids cannot force refetches)
LEEWAY_S = 30
NETWORK_ERRORS = (jwt.PyJWKClientConnectionError, httpx.HTTPError, urllib.error.URLError, OSError, TimeoutError)

_lock = threading.RLock()  # re-entrant: _key_for holds it while _client() takes it again
_clients: dict[str, jwt.PyJWKClient] = {}
# per certs URL: {"keys": {kid: key}, "fetched_at": last successful fetch, "attempt_at": last fetch attempt}
_cache: dict[str, dict] = {}


def _now() -> float:
    return time.time()


class KeyUnavailable(Exception):
    pass


def enabled() -> bool:
    return bool(S.cf_access_team_domain and S.cf_access_aud)


def issuer() -> str:
    return f"https://{S.cf_access_team_domain}"


def certs_url() -> str:
    return f"{issuer()}/cdn-cgi/access/certs"


def _client() -> jwt.PyJWKClient:
    url = certs_url()
    with _lock:
        c = _clients.get(url)
        if c is None:
            c = jwt.PyJWKClient(url, cache_keys=True, cache_jwk_set=True, lifespan=JWKS_LIFESPAN_S, timeout=10)
            _clients[url] = c
        return c


def _fetch_keys() -> dict:
    data = _client().fetch_data()
    keys = {}
    for k in jwt.PyJWKSet.from_dict(data).keys:
        if k.key_id:
            keys[k.key_id] = k.key
    return keys


def _key_for(kid: str | None):
    """The signing key for `kid`.
    - Keys are refetched when the set is older than JWKS_LIFESPAN_S or the kid is unknown, but at most once
      per REFETCH_MIN_S: a token with an uncached kid inside that window is rejected without a fetch.
    - A successful fetch is authoritative: a kid it does not contain is rejected (rotated out).
    - Only a NETWORK failure falls back to the last good keys, and only if they are under LAST_GOOD_TTL_S old."""
    if not kid:
        raise KeyUnavailable("token has no kid")
    url, now = certs_url(), _now()
    with _lock:
        c = _cache.setdefault(url, {"keys": {}, "fetched_at": None, "attempt_at": None})
        stale = c["fetched_at"] is None or now - c["fetched_at"] >= JWKS_LIFESPAN_S
        if kid in c["keys"] and not stale:
            return c["keys"][kid]
        may_fetch = c["attempt_at"] is None or now - c["attempt_at"] >= REFETCH_MIN_S
        if may_fetch:
            c["attempt_at"] = now
            try:
                keys = _fetch_keys()
            except NETWORK_ERRORS:
                keys = None  # outage: fall through to the last good keys
            else:
                c["keys"], c["fetched_at"] = keys, now
                if kid not in keys:
                    raise KeyUnavailable("kid not in the current key set")
                return keys[kid]
        if kid in c["keys"] and c["fetched_at"] is not None and now - c["fetched_at"] < LAST_GOOD_TTL_S:
            return c["keys"][kid]
        raise KeyUnavailable("no usable key for this kid")


def verify(token: str | None) -> str | None:
    """The lower-cased email of a valid Access JWT for this application, else None. Never raises."""
    if not token or not enabled():
        return None
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256":
            return None
        key = _key_for(header.get("kid"))
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=S.cf_access_aud, issuer=issuer(),
                            leeway=LEEWAY_S, options={"require": ["exp", "iat", "email"]})
        email = claims.get("email")
        if not isinstance(email, str) or "@" not in email:  # service tokens carry no email
            return None
        return email.strip().lower()
    except Exception:  # noqa: BLE001 - any failure is "not signed in via Access"
        return None


def reset() -> None:
    """Drop cached key sets (tests, settings changes)."""
    with _lock:
        _clients.clear()
        _cache.clear()
