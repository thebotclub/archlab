"""Per-build LiteLLM keys (architecture review 2026-11-11 M3).

The core holds a MINTER key belonging to LiteLLM user `archlab-core` (user budget $150 / 30 d). For each
build attempt it mints a key that is:
  - key_type llm_api      model-call routes only: it cannot mint further keys or manage anything
  - models                the builder model + its small helper model only
  - max_budget $15, 4 h   so a leaked/exfiltrated key is worth at most $15 for a few hours
and revokes it as soon as the build is collected. The builder pod reaches LiteLLM through the egress
proxy and nothing else."""
import httpx

from .config import S, secret

BUILD_KEY_BUDGET_USD = 15.0
BUILD_KEY_TTL = "4h"


def _h() -> dict:
    return {"Authorization": f"Bearer {secret('ARCHLAB_LITELLM_MINTER_KEY')}", "Content-Type": "application/json"}


def mint_builder_key(pid: str, attempt: int) -> tuple[str, str]:
    """-> (key, alias). Only the alias may be persisted (review 2 N-L1)."""
    alias = f"archlab-build-{pid}-a{attempt}"
    revoke_alias(alias)  # a crashed earlier attempt of this step may have minted one already
    r = httpx.post(f"{S.litellm_base}/key/generate", headers=_h(), timeout=30, json={
        "key_alias": alias, "max_budget": BUILD_KEY_BUDGET_USD, "duration": BUILD_KEY_TTL,
        "models": [S.model_builder, S.model_builder_small], "key_type": "llm_api",
        "max_parallel_requests": 4, "metadata": {"project": pid, "attempt": attempt, "purpose": "archlab builder"}})
    r.raise_for_status()
    return r.json()["key"], alias


def revoke_alias(alias: str) -> None:
    try:
        httpx.post(f"{S.litellm_base}/key/delete", headers=_h(), timeout=30, json={"key_aliases": [alias]})
    except Exception:  # noqa: BLE001 - the key expires on its own after BUILD_KEY_TTL
        pass


def revoke(key: str) -> None:
    try:
        httpx.post(f"{S.litellm_base}/key/delete", headers=_h(), timeout=30, json={"keys": [key]})
    except Exception:  # noqa: BLE001 - the key expires on its own after BUILD_KEY_TTL
        pass
