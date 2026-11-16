"""Beacon-derived hidden evaluation salt (verifiability phase C, schema v2).

Before v2 the core drew the evaluation salt itself at Seal-1, so only the operator's word said it was not
chosen. From v2 on nobody chooses it:

    round  = written INTO the Seal-2 document when it is created, before it is committed or stamped:
             the first drand round whose time is after (creation time + delay_s + margin_s)
    salt   = int.from_bytes(sha256(seal2_commitment || randomness(round))[:8], "big") >> 2

and a verifier requires, from public evidence only:
    round time > every RFC 3161 genTime over the Seal-2 commitment + delay_s   (stamped before the round)
    round time > the Seal-2 Rekor entry's integratedTime + delay_s             (logged, once, before it)
    exactly one Rekor entry under the project key named in Seal-1               (sealkit.rekor)

So the round is fixed by the committed document itself (no anchor the operator can move by re-stamping),
the only Seal-2 that can be published is the one logged before the round existed, and the round's
randomness is unpredictable: nobody, the operator included, could know the salt while the instrument
(harness, image, runner) could still change. Anyone can recompute it (tools/verify.py).

Chain: drand "default" mainnet (League of Entropy), scheme pedersen-bls-chained (BLS12-381, public key on
G1, signatures on G2, message = sha256(previous_signature || round as uint64 big-endian),
randomness = sha256(signature)). Parameters fetched once from https://api.drand.sh/info on 2026-11-16 and
cross-checked byte-for-byte against api2.drand.sh, api3.drand.sh and drand.cloudflare.com.

Verification: the BLS signature is checked against the pinned group public key with py_ecc (Ethereum
Foundation, pure Python). The core REQUIRES it (review F4: no silent fallback in production).
tools/verify.py without py_ecc may only report a NOTE that drand.cloudflare.com and a drand.sh relay
served the same signature; that is never counted as a verified check."""
from __future__ import annotations

import hashlib
import json
import urllib.request
from datetime import datetime, timezone

# ---- pinned chain (drand default mainnet; https://api.drand.sh/info, fetched 2026-11-16) ----
CHAIN_HASH = "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce"
PUBLIC_KEY = ("868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31")
GENESIS_TIME = 1595431050
PERIOD = 30
SCHEME_ID = "pedersen-bls-chained"
DELAY_S = 60      # verified: the round is at least this long after every stamp / log entry of Seal-2
MARGIN_S = 300    # commit time: room for TSA stamping, ledger push and the Rekor entry before that bound
CLOUDFLARE = "https://drand.cloudflare.com"
RELAYS = (CLOUDFLARE, "https://api.drand.sh", "https://api2.drand.sh", "https://api3.drand.sh")
USER_AGENT = "archlab-beacon/1"  # relays behind Cloudflare refuse the default Python-urllib agent

RULE_NAME = "drand-seal2-round-v1"
SALT_ALG = "int.from_bytes(sha256(bytes.fromhex(seal2_commitment) + bytes.fromhex(randomness))[:8], 'big') >> 2"
# Every rule a Seal-1 may name. A rule is never edited once used: a new chain or delay is a new name.
RULES = {
    RULE_NAME: {"rule": RULE_NAME, "source": "drand", "chain_hash": CHAIN_HASH, "scheme": SCHEME_ID,
                "public_key": PUBLIC_KEY, "genesis_time": GENESIS_TIME, "period": PERIOD, "delay_s": DELAY_S,
                "margin_s": MARGIN_S,
                "round": "seal-2 field beacon_round, set when the seal-2 document is created: first round r with "
                         "genesis_time + (r - 1) * period > creation time + delay_s + margin_s",
                "checked": "round time > every RFC 3161 genTime over the seal-2 commitment + delay_s, and > the "
                           "integratedTime of the single seal-2 Rekor entry + delay_s",
                "salt": SALT_ALG},
}


class BeaconError(ValueError):
    pass


def salt_rule() -> dict:
    """The rule a new Seal-1 commits to."""
    return dict(RULES[RULE_NAME])


def rule_problems(rule) -> list[str]:
    if not isinstance(rule, dict) or rule.get("rule") not in RULES:
        return ["eval_salt_rule names no known beacon rule"]
    if rule != RULES[rule["rule"]]:
        return [f"eval_salt_rule differs from the pinned rule {rule['rule']}"]
    return []


def uses_beacon(seal1: dict | None) -> bool:
    """Schema v2+. Strict (review F3): a malformed schema_version raises instead of reading as v1."""
    if not seal1 or "schema_version" not in seal1:
        return False
    v = seal1["schema_version"]
    if type(v) is not int or v not in (1, 2):
        raise BeaconError(f"malformed schema_version {v!r}")
    return v >= 2


def _epoch(t) -> int:
    if isinstance(t, (int, float)) and not isinstance(t, bool):
        return int(t)
    d = datetime.fromisoformat(str(t).replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise BeaconError(f"timestamp without a time zone: {t}")
    return int(d.timestamp())


def anchor_time(gen_times: dict) -> int:
    """Latest genTime (UTC epoch seconds) among the RFC 3161 replies over the Seal-2 commitment."""
    if not gen_times:
        raise BeaconError("no RFC 3161 timestamp over the seal-2 commitment")
    return max(_epoch(t) for t in gen_times.values())


def round_time(rnd: int, rule: dict | None = None) -> int:
    r = rule or RULES[RULE_NAME]
    return r["genesis_time"] + (int(rnd) - 1) * r["period"]


def round_after(t: int, rule: dict | None = None) -> int:
    """First round whose time is strictly after t + delay."""
    r = rule or RULES[RULE_NAME]
    x = int(t) + r["delay_s"] - r["genesis_time"]
    if x < 0:
        raise BeaconError("time precedes the chain's genesis")
    return x // r["period"] + 2


def round_for_seal2(now: int, rule: dict | None = None) -> int:
    """The round a Seal-2 created at `now` names: first round after now + delay + margin."""
    r = rule or RULES[RULE_NAME]
    return round_after(int(now) + r["margin_s"], r)


def timing_problems(rnd: int, gen_times: dict, rekor_time: int | None, rule: dict | None = None) -> list[str]:
    """Was the named round still in the future (by delay_s) when Seal-2 was stamped and logged?"""
    r = rule or RULES[RULE_NAME]
    out, t = [], round_time(rnd, r)
    if not gen_times:
        return ["no RFC 3161 timestamp over the seal-2 commitment"]
    late = {n: g for n, g in gen_times.items() if not t > _epoch(g) + r["delay_s"]}
    if late:
        out.append(f"round {rnd} ({_iso(t)}) is not {r['delay_s']} s after the seal-2 timestamps {late}")
    if rekor_time is None:
        out.append("no Rekor entry time for seal-2")
    elif not t > int(rekor_time) + r["delay_s"]:
        out.append(f"round {rnd} ({_iso(t)}) is not {r['delay_s']} s after the seal-2 Rekor entry ({_iso(rekor_time)})")
    return out


def randomness(signature_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(signature_hex)).hexdigest()


def message(rnd: int, previous_signature_hex: str) -> bytes:
    return hashlib.sha256(bytes.fromhex(previous_signature_hex) + int(rnd).to_bytes(8, "big")).digest()


def bls_verify(rnd: int, signature_hex: str, previous_signature_hex: str, public_key_hex: str = PUBLIC_KEY) -> bool | None:
    """True/False for the pinned chain's BLS signature; None when py_ecc is not installed."""
    try:
        from py_ecc.bls import G2Basic  # DST BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_ = drand's chained scheme
    except ImportError:
        return None
    try:
        return bool(G2Basic.Verify(bytes.fromhex(public_key_hex), message(rnd, previous_signature_hex),
                                   bytes.fromhex(signature_hex)))
    except Exception:  # noqa: BLE001 - malformed points are simply invalid
        return False


def bls_available() -> bool:
    try:
        import py_ecc.bls  # noqa: F401
        return True
    except ImportError:
        return False


def derive_salt(seal2_commitment: str, randomness_hex: str) -> int:
    """62-bit non-negative int: fits Postgres bigint and every numpy seed sequence."""
    h = hashlib.sha256(bytes.fromhex(seal2_commitment) + bytes.fromhex(randomness_hex)).digest()
    return int.from_bytes(h[:8], "big") >> 2


def _get(url: str, timeout: int) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def relay_signatures(rnd: int, relays=RELAYS, timeout: int = 20, get=_get) -> dict[str, str]:
    """relay -> signature it serves for `rnd` (relays that fail are left out)."""
    out = {}
    for base in relays:
        try:
            b = get(f"{base}/{CHAIN_HASH}/public/{int(rnd)}", timeout)
            if int(b.get("round", -1)) == int(rnd):
                out[base] = str(b["signature"]).lower()
        except Exception:  # noqa: BLE001
            pass
    return out


def relays_confirm(sigs: dict[str, str], signature: str) -> bool:
    """The no-py_ecc fallback rule: drand.cloudflare.com AND a drand.sh relay serve this signature, and no
    relay serves another."""
    agree = {r for r, s in sigs.items() if s == signature}
    return (CLOUDFLARE in agree and any(r.endswith(".drand.sh") for r in agree) and len(agree) == len(sigs))


def fetch_round(rnd: int, relays=RELAYS, timeout: int = 20, get=_get, require_bls: bool = True) -> dict:
    """Fetch round `rnd` of the pinned chain and verify its BLS signature against the pinned key.

    `require_bls` (the core always): py_ecc missing -> BeaconError, never a weaker check (review F4).
    Without it, the relay rule above applies. A relay that serves anything else is recorded, never trusted.
    Raises BeaconError when the round cannot be accepted (not published yet, unreachable, invalid)."""
    answers, errors = {}, {}
    for base in relays:
        try:
            b = get(f"{base}/{CHAIN_HASH}/public/{int(rnd)}", timeout)
            if int(b.get("round", -1)) != int(rnd):
                raise BeaconError(f"relay answered round {b.get('round')}")
            sig, prev = str(b["signature"]).lower(), str(b.get("previous_signature", "")).lower()
            if b.get("randomness") and str(b["randomness"]).lower() != randomness(sig):
                raise BeaconError("randomness != sha256(signature)")
            answers[base] = (sig, prev)
        except Exception as e:  # noqa: BLE001
            errors[base] = f"{type(e).__name__}: {str(e)[:120]}"
    if not answers:
        raise BeaconError(f"round {rnd}: no relay answered ({errors})")
    by_sig: dict[tuple, list[str]] = {}
    for base, sp in answers.items():
        by_sig.setdefault(sp, []).append(base)
    verified, have_bls = None, False
    for sp, bases in by_sig.items():
        ok = bls_verify(rnd, sp[0], sp[1])
        have_bls = ok is not None
        if ok and verified is None:
            verified = sp  # keep checking the others so a lying relay is recorded
        elif ok is False:
            for b in bases:
                errors[b] = "BLS signature does not verify"
    if verified is None:
        if have_bls:
            raise BeaconError(f"round {rnd}: no relay returned a valid signature ({errors})")
        if require_bls:
            raise BeaconError("py_ecc is not installed: the core never accepts a drand round without checking "
                              "its BLS signature")
        sp = next(iter(by_sig))
        if len(by_sig) != 1 or not relays_confirm({b: s[0] for b, s in answers.items()}, sp[0]):
            raise BeaconError(f"round {rnd}: py_ecc unavailable and the relays do not confirm one signature ({errors})")
        verified = sp
    sig, prev = verified
    return {"chain_hash": CHAIN_HASH, "round": int(rnd), "round_time_utc": _iso(round_time(rnd)),
            "signature": sig, "previous_signature": prev, "randomness": randomness(sig),
            "bls_verified": have_bls,
            "relays_agreeing": sorted(by_sig[verified]),
            "relays_rejected": {b: e for b, e in sorted(errors.items())}}


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(int(epoch), timezone.utc).isoformat()


def beacon_doc(project_id: str, seal2: dict, seal2_commitment: str, gen_times: dict, rekor_time: int,
               fetched: dict) -> dict:
    """The post-Seal-2 'beacon' stage document (committed, timestamped and ledgered like any seal)."""
    rule = salt_rule()
    rnd = seal2.get("beacon_round")
    if type(rnd) is not int or fetched["round"] != rnd:
        raise BeaconError(f"fetched round {fetched['round']} but seal-2 names {rnd!r}")
    probs = timing_problems(rnd, gen_times, rekor_time, rule)
    if probs:
        raise BeaconError("; ".join(probs))
    return {"kind": "beacon", "schema_version": 2, "project_id": project_id, "seal2_commitment": seal2_commitment,
            "rule": rule, "evidence": {"seal2_tsa_gen_times": dict(sorted(gen_times.items())),
                                       "seal2_rekor_integrated_time": int(rekor_time)},
            "drand": fetched, "eval_salt": derive_salt(seal2_commitment, fetched["randomness"])}


def verify_record(doc: dict, *, seal1: dict, seal2: dict, seal2_commitment: str, gen_times: dict,
                  rekor_time: int | None, revealed_salt: int | None = None, relay_check=None) -> list[tuple]:
    """Every check a third party makes on a revealed beacon record. Returns (status, message) pairs:
    status True = verified, False = failed, None = NOTE (shown, never counted as verified).
    `relay_check(round) -> {relay: signature}` is used only when py_ecc is missing."""
    out: list[tuple] = []
    rule = seal1.get("eval_salt_rule")
    probs = rule_problems(rule)
    out.append((not probs, "Seal-1 names the pinned beacon rule " + str((rule or {}).get("rule"))
                + (f" ({'; '.join(probs)})" if probs else "")))
    if probs:
        return out
    out.append((doc.get("kind") == "beacon" and doc.get("rule") == rule, "beacon record uses the rule Seal-1 committed to"))
    out.append((doc.get("seal2_commitment") == seal2_commitment, "beacon record chains to the seal-2 commitment"))
    want = seal2.get("beacon_round")
    d = doc.get("drand") or {}
    out.append((type(want) is int and d.get("round") == want,
                f"drand round {d.get('round')} is the round the committed Seal-2 names ({want})"))
    if type(want) is not int:
        return out
    tp = timing_problems(want, gen_times, rekor_time, rule)
    out.append((not tp, f"round {want} was published more than {rule['delay_s']} s after every seal-2 timestamp and "
                        "its Rekor entry" + (f" ({'; '.join(tp)})" if tp else "")))
    out.append((d.get("chain_hash") == rule["chain_hash"], "drand chain is the pinned chain"))
    sig, prev = str(d.get("signature", "")), str(d.get("previous_signature", ""))
    try:
        rnd_ok = d.get("randomness") == randomness(sig)
    except ValueError:
        rnd_ok = False
    out.append((rnd_ok, "drand randomness = sha256(signature)"))
    ok = bls_verify(want, sig, prev, rule["public_key"]) if rnd_ok else False
    if ok is None:
        sigs = relay_check(want) if relay_check else {}
        if relays_confirm(sigs, sig):
            out.append((None, f"drand signature NOT cryptographically checked (py_ecc missing); "
                              f"{len(sigs)} relays incl. drand.cloudflare.com and drand.sh serve it "
                              "(pip install py_ecc for the real check)"))
        else:
            out.append((False, f"drand signature unconfirmed: py_ecc missing and relays {sorted(sigs)} do not "
                               "agree (need drand.cloudflare.com and a drand.sh relay)"))
    else:
        out.append((ok, "drand BLS signature verifies against the pinned group key"))
    if rnd_ok:
        salt = derive_salt(seal2_commitment, d["randomness"])
        out.append((doc.get("eval_salt") == salt, "eval salt recomputes from seal-2 commitment + drand randomness"))
        if revealed_salt is not None:
            out.append((int(revealed_salt) == salt, "the revealed eval salt (given to the runs) is the derived one"))
    return out
