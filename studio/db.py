"""Postgres access: a small pool, SQL migrations from db/*.sql, and helpers used across stages."""
import json
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .config import secret

_pool: ConnectionPool | None = None
MIGRATIONS = Path(__file__).resolve().parent.parent / "db"


def dsn() -> str:
    return secret("ARCHLAB_DSN")


def owner_dsn() -> str:
    """Schema-owner DSN: ONLY the migration Job mounts it (review H1)."""
    return secret("ARCHLAB_OWNER_DSN")


def pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(dsn(), min_size=1, max_size=8, kwargs={"row_factory": dict_row}, open=True)
    return _pool


@contextmanager
def tx():
    with pool().connection() as c:
        with c.transaction():
            yield c


def q(sql: str, *args) -> list[dict]:
    with tx() as c:
        cur = c.execute(sql, args)
        return cur.fetchall() if cur.description else []


def q1(sql: str, *args) -> dict | None:
    rows = q(sql, *args)
    return rows[0] if rows else None


def migrate() -> list[str]:
    """Run as the schema owner (migration Job), never as the app role."""
    import psycopg
    files = sorted(p for p in MIGRATIONS.glob("[0-9][0-9][0-9]_*.sql"))
    with psycopg.connect(owner_dsn(), row_factory=dict_row) as c, c.transaction():
        c.execute("CREATE SCHEMA IF NOT EXISTS studio")
        c.execute("CREATE TABLE IF NOT EXISTS studio.schema_migrations (name text PRIMARY KEY, at timestamptz DEFAULT now())")
        done = {r["name"] for r in c.execute("SELECT name FROM studio.schema_migrations").fetchall()}
        applied = []
        for f in files:
            if f.name in done:
                continue
            c.execute(f.read_text())
            c.execute("INSERT INTO studio.schema_migrations(name) VALUES (%s)", (f.name,))
            applied.append(f.name)
    return applied


def event(project_id: str | None, kind: str, message: str, *, stage: str | None = None,
          actor: str = "system", data: Any = None) -> None:
    q("INSERT INTO studio.events(project_id, stage, kind, actor, message, data) VALUES (%s,%s,%s,%s,%s,%s)",
      project_id, stage, kind, actor, message, Jsonb(data) if data is not None else None)


def set_project(project_id: str, **fields) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k} = %s" for k in fields)
    q(f"UPDATE studio.projects SET {cols}, updated_at = now() WHERE id = %s", *fields.values(), project_id)


def project(project_id: str) -> dict | None:
    return q1("SELECT * FROM studio.projects WHERE id = %s", project_id)


GPU_SPEND_SQL = """SELECT coalesce(sum(CASE WHEN kind IN ('gpu','gpu_reserved') THEN usd
                                    WHEN kind = 'gpu_release' THEN -usd ELSE 0 END), 0) AS s FROM studio.spend"""


def pending_migrations() -> list[str]:
    files = sorted(p.name for p in MIGRATIONS.glob("[0-9][0-9][0-9]_*.sql"))
    try:
        done = {r["name"] for r in q("SELECT name FROM studio.schema_migrations")}
    except Exception:  # noqa: BLE001 - no table yet
        return files
    return [f for f in files if f not in done]


def month_spend(kind: str) -> float:
    if kind == "gpu":
        r = q1(GPU_SPEND_SQL + " WHERE at >= date_trunc('month', now())")
    else:
        r = q1("SELECT coalesce(sum(usd),0) AS s FROM studio.spend WHERE kind = %s AND at >= date_trunc('month', now())", kind)
    return float(r["s"]) if r else 0.0


def project_spend(project_id: str, kind: str) -> float:
    if kind == "gpu":
        r = q1(GPU_SPEND_SQL + " WHERE project_id = %s", project_id)
    else:
        r = q1("SELECT coalesce(sum(usd),0) AS s FROM studio.spend WHERE project_id = %s AND kind = %s", project_id, kind)
    return float(r["s"]) if r else 0.0


def add_spend(project_id: str | None, kind: str, usd: float, detail: Any = None) -> None:
    q("INSERT INTO studio.spend(project_id, kind, usd, detail) VALUES (%s,%s,%s,%s)",
      project_id, kind, usd, Jsonb(detail) if detail is not None else None)


def jdump(o: Any) -> str:
    return json.dumps(o, indent=2, sort_keys=True, default=str)
