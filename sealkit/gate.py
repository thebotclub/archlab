"""Broker launch gate (review B2 + H4). A pure function so the broker, tests and auditors share one rule."""
from .schema import SealError

INFRA_KINDS = {"preempted", "oom", "node_lost", "provider_error"}


def check_launch(manifest: dict, seal1: dict, seal2: dict | None, attempts: list[dict]) -> None:
    """Raise SealError unless this job may launch.

    attempts: prior launch-log rows for this project, each {seed, attempt, outcome, infra_evidence}.
    """
    if seal2 is None or not seal2.get("sealed_at"):
        raise SealError("no timestamped seal-2: the build is not sealed, so no GPU job may run")
    if manifest.get("harness_tree") != seal2["harness_tree"]:
        raise SealError("manifest harness_tree != seal-2")
    if manifest.get("image_digest") != seal2["image_digest"]:
        raise SealError("manifest image_digest != seal-2")
    seed = manifest.get("seed")
    if not isinstance(seed, int) or not seal1["seeds"]["start"] <= seed < seal1["seeds"]["end"]:
        raise SealError(f"seed {seed} outside the sealed block")
    prior = sorted((a for a in attempts if a["seed"] == seed), key=lambda a: a["attempt"])
    if prior:
        last = prior[-1]
        if last.get("outcome") is None:
            raise SealError(f"seed {seed} attempt {last['attempt']} is still running")
        if last["outcome"] not in INFRA_KINDS or not last.get("infra_evidence"):
            raise SealError(f"seed {seed} already produced a result ({last['outcome']}); "
                            "re-runs need infra-failure evidence (H4: no rerun-until-pass)")
        if len(prior) >= seal1["max_attempts_per_seed"]:
            raise SealError(f"seed {seed} hit the sealed max_attempts_per_seed")
    if manifest.get("attempt") != len(prior) + 1:
        raise SealError("attempt number must be the next in sequence")
