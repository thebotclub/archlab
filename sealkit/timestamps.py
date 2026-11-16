"""Third-party time evidence over a commitment (review B1): RFC 3161 from two independent TSAs + OpenTimestamps.
Proof files are stored next to the commitment in the ledger. Git commit dates are NOT evidence."""
import hashlib
import io
import os
import re
import subprocess
import tempfile
import urllib.request
from datetime import datetime, timezone

TSAS = [  # the first two that grant are kept; freetsa is the fallback
    ("digicert", "http://timestamp.digicert.com"),
    ("sectigo", "http://timestamp.sectigo.com"),
    ("freetsa", "https://freetsa.org/tsr"),
]
OTS_CALENDARS = [
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
]


class TimestampError(RuntimeError):
    pass


def _openssl(*args, data=None) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise TimestampError(f"openssl {' '.join(args[:2])} failed: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout


def rfc3161_request(digest_hex: str) -> bytes:
    return _openssl("ts", "-query", "-digest", digest_hex, "-sha256", "-cert")


def rfc3161_inspect(tsr: bytes) -> dict:
    """Status, message imprint and genTime of a TSA reply."""
    fd, path = tempfile.mkstemp(suffix=".tsr")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(tsr)
        text = _openssl("ts", "-reply", "-in", path, "-text").decode()
    finally:
        os.unlink(path)
    status = re.search(r"Status:\s*(\S+)", text)
    when = re.search(r"Time stamp:\s*(.+)", text)
    block = re.search(r"Message data:\s*\n((?:\s+[0-9a-f]{4} - .*\n?)+)", text)
    if not (status and when and block):
        raise TimestampError("unparseable TSR")
    digest = ""
    for line in block.group(1).splitlines():
        if " - " in line:
            hexpart = line.split(" - ", 1)[1][:48]  # 16 bytes "xx xx ...-xx ..." then ASCII column
            digest += re.sub(r"[^0-9a-f]", "", hexpart)
    gen = datetime.strptime(" ".join(when.group(1).replace(" GMT", "").split()), "%b %d %H:%M:%S %Y")
    return {"status": status.group(1).rstrip("."), "digest": digest,
            "gen_time": gen.replace(tzinfo=timezone.utc).isoformat()}


# Pinned trust anchors (verifiability review finding 7): TSA replies chain to exactly these roots, not to
# whatever the host's CA bundle trusts. sha256 of each DER certificate in sealkit/tsa-roots.pem:
TSA_ROOTS_PEM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tsa-roots.pem")
TSA_ROOT_BY_NAME = {  # second review #6: each TSA name verifies only against its own root
    "digicert": "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988",  # DigiCert Trusted Root G4
    "sectigo": "e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2",   # USERTrust RSA CA (via R46)
    "freetsa": "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc",   # FreeTSA.org Root CA
}
TSA_ROOT_SHA256 = set(TSA_ROOT_BY_NAME.values())


def _root_blocks() -> dict[str, str]:
    """sha256 -> PEM block of every certificate in the pinned file, after checking it holds exactly the
    pinned roots."""
    import base64
    text = open(TSA_ROOTS_PEM, encoding="ascii").read()
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S)
    got = {hashlib.sha256(base64.b64decode("".join(b.split()))).hexdigest():
           "-----BEGIN CERTIFICATE-----" + b + "-----END CERTIFICATE-----" + chr(10) for b in blocks}
    if set(got) != TSA_ROOT_SHA256 or len(blocks) != len(TSA_ROOT_SHA256):
        raise TimestampError("sealkit/tsa-roots.pem does not hold exactly the pinned TSA roots")
    return got


def pinned_roots() -> str:
    """Path of the pinned root file, after checking it holds exactly the pinned certificates."""
    _root_blocks()
    return TSA_ROOTS_PEM


def rfc3161_verify(tsr: bytes, digest_hex: str, cafile: str | None = None, tsa: str | None = None) -> None:
    """Verify the TSA's signature and certificate chain against the PINNED roots (review L5, finding 7).
    With `tsa` (a TSA_ROOT_BY_NAME name) only that TSA's own root is trusted (second review #6), so a reply
    from one TSA can never stand in for another. Raises TimestampError unless the reply is a valid
    signature over exactly this digest."""
    tmp = None
    if cafile:
        ca = cafile
    elif tsa is not None:
        if tsa not in TSA_ROOT_BY_NAME:
            raise TimestampError(f"unknown TSA name {tsa!r}")
        fd, tmp = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(_root_blocks()[TSA_ROOT_BY_NAME[tsa]])
        ca = tmp
    else:
        ca = pinned_roots()
    fd, path = tempfile.mkstemp(suffix=".tsr")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(tsr)
        out = _openssl("ts", "-verify", "-in", path, "-digest", digest_hex, "-CAfile", ca).decode(errors="replace")
    finally:
        os.unlink(path)
        if tmp:
            os.unlink(tmp)
    if "Verification: OK" not in out:
        raise TimestampError(f"TSA reply did not verify: {out[-200:]}")


def rfc3161_stamp(digest_hex: str, need: int = 2, tsas=TSAS, timeout: int = 20) -> dict[str, bytes]:
    q = rfc3161_request(digest_hex)
    out: dict[str, bytes] = {}
    errs = []
    for name, url in tsas:
        if len(out) >= need:
            break
        try:
            req = urllib.request.Request(url, data=q, headers={"Content-Type": "application/timestamp-query"})
            tsr = urllib.request.urlopen(req, timeout=timeout).read()
            info = rfc3161_inspect(tsr)
            if info["status"] != "Granted" or info["digest"] != digest_hex:
                raise TimestampError(f"status={info['status']} imprint_match={info['digest'] == digest_hex}")
            rfc3161_verify(tsr, digest_hex, tsa=name)
            out[name] = tsr
        except Exception as e:  # noqa: BLE001 - try the next TSA
            errs.append(f"{name}: {e}")
    if len(out) < need:
        raise TimestampError(f"only {len(out)}/{need} TSAs granted: {errs}")
    return out


def ots_stamp(digest_hex: str, calendars=OTS_CALENDARS, need: int = 2) -> bytes:
    """Pending OpenTimestamps proof; Bitcoin-anchored after a few hours (upgrade later with `ots upgrade`)."""
    from opentimestamps.calendar import RemoteCalendar
    from opentimestamps.core.op import OpAppend, OpSHA256
    from opentimestamps.core.serialize import StreamSerializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

    dtf = DetachedTimestampFile(OpSHA256(), Timestamp(bytes.fromhex(digest_hex)))
    tip = dtf.timestamp.ops.add(OpAppend(os.urandom(16))).ops.add(OpSHA256())
    ok, errs = 0, []
    for url in calendars:
        try:
            tip.merge(RemoteCalendar(url).submit(tip.msg, timeout=15))
            ok += 1
        except Exception as e:  # noqa: BLE001
            errs.append(f"{url}: {e}")
    if ok < need:
        raise TimestampError(f"only {ok}/{need} OTS calendars accepted: {errs}")
    buf = io.BytesIO()
    dtf.serialize(StreamSerializationContext(buf))
    return buf.getvalue()
