"""Owner alerts (architecture review 2026-11-11 H8): Telegram DM to the lab owner, de-duplicated per key.

send(text, key, every_h) - at most one message per key per `every_h` hours (studio.alerts).
The de-duplication record is written only AFTER Telegram accepted the message (review 2, N-M5), so a
delivery failure is retried on the next call instead of silencing the key.
heartbeat() - written by every health run; an external dead-man check on `dev` alerts if it goes stale.
Never raises: alerting must not break the thing that is alerting. Failures are logged as events."""
import httpx

from . import db
from .config import S, secret


def _telegram(text: str) -> None:
    tok = secret("ARCHLAB_ALERT_BOT_TOKEN")
    r = httpx.post(f"https://api.telegram.org/bot{tok}/sendMessage", timeout=20,
                   json={"chat_id": S.require("alert_chat_id"), "text": text[:3900], "disable_web_page_preview": True})
    r.raise_for_status()
    if not r.json().get("ok"):
        raise RuntimeError(f"telegram refused: {r.text[:200]}")


def _due(key: str, every_h: float) -> bool:
    row = db.q1("""SELECT last_sent > now() - make_interval(secs => %s) AS recent FROM studio.alerts WHERE key=%s""",
                every_h * 3600, key)
    return row is None or not row["recent"]


def send(text: str, key: str | None = None, every_h: float = 6.0, force: bool = False) -> bool:
    """Returns True if a message was delivered."""
    key = key or text[:80]
    try:
        if not force and not _due(key, every_h):
            db.q("UPDATE studio.alerts SET count = count + 1 WHERE key=%s", key)
            return False
        _telegram(f"[ArchLab] {text}")
        db.q("""INSERT INTO studio.alerts(key, last_sent, count, last_text) VALUES (%s, now(), 1, %s)
                ON CONFLICT (key) DO UPDATE SET last_sent=now(), count=studio.alerts.count + 1,
                last_text=EXCLUDED.last_text""", key, text[:2000])
        return True
    except Exception as e:  # noqa: BLE001
        try:
            db.event(None, "error", f"alert delivery failed ({key}): {type(e).__name__}: {str(e)[:200]}")
        except Exception:  # noqa: BLE001
            pass
        return False


def heartbeat() -> None:
    db.q("""INSERT INTO studio.alerts(key, last_sent, count, last_text) VALUES ('heartbeat', now(), 1, 'health ran')
            ON CONFLICT (key) DO UPDATE SET last_sent=now(), count=studio.alerts.count + 1""")
