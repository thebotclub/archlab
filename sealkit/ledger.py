"""Write a seal into a ledger checkout: projects/<id>/<stage>.commit.json + 2x .tsr + .ots.
Only the core seal service holds the ledger push credential (review B1.3); agent pods never do.
The salt is returned to the caller for the private store and is never written to the public ledger."""
import json
from datetime import datetime, timezone
from pathlib import Path

from .commitment import commit
from .timestamps import ots_stamp, rfc3161_inspect, rfc3161_stamp

STAGES = ("seal-1", "seal-2")


def seal_to_ledger(ledger_dir: Path, project_id: str, stage: str, doc: dict, *, stamp: bool = True) -> dict:
    if stage not in STAGES:
        raise ValueError(stage)
    d = Path(ledger_dir) / "projects" / project_id
    p = d / f"{stage}.commit.json"
    if p.exists():
        raise FileExistsError(f"{p} exists: seals are immutable")
    c, salt = commit(doc)
    d.mkdir(parents=True, exist_ok=True)
    rec = {"project_id": project_id, "stage": stage, "commitment": c, "alg": "sha256(salt32||canonical_json)",
           "recorded_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "proofs": {}}
    if stamp:
        for name, tsr in rfc3161_stamp(c).items():
            (d / f"{stage}.{name}.tsr").write_bytes(tsr)
            rec["proofs"][name] = {"file": f"{stage}.{name}.tsr", "gen_time": rfc3161_inspect(tsr)["gen_time"]}
        (d / f"{stage}.ots").write_bytes(ots_stamp(c))
        rec["proofs"]["ots"] = {"file": f"{stage}.ots", "status": "pending-bitcoin"}
    p.write_text(json.dumps(rec, indent=2) + "\n")
    return {"record": rec, "salt_hex": salt.hex()}
