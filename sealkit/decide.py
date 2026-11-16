"""ANALYSE without an analyst agent (review H3): run the Seal-1 decision script on raw run files.
The runner checks the script hash, ties every result to Seal-2 and to the hash recorded in the launch
log when the run ended (review C1), checks each result's arm against the sealed seed->arm mapping, and
recomputes counts itself."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from .canonical import sha256_file
from .schema import VERDICTS, SealError, arm_for_seed


def run_decision(script: Path, seal1: dict, seal2: dict, results_dir: Path, attempts: list[dict],
                 timeout: int = 600, expected_sha: dict[str, str] | None = None) -> dict:
    if sha256_file(script) != seal1["decision"]["sha256"]:
        raise SealError("decision script differs from seal-1 (hash mismatch)")
    files = sorted(Path(results_dir).glob("*/result.json"))
    hashes = {}
    for f in files:
        raw = f.read_bytes()
        hashes[f.parent.name] = hashlib.sha256(raw).hexdigest()
        if expected_sha is not None and expected_sha.get(f.parent.name) != hashes[f.parent.name]:
            raise SealError(f"{f.parent.name}: result.json differs from the hash recorded in the launch log")
        r = json.loads(raw)
        if r.get("harness_tree") != seal2["harness_tree"] or r.get("image_digest") != seal2["image_digest"]:
            raise SealError(f"{f}: result was not produced by the sealed build")
        if "arm_seeds" in seal1:
            seed = r.get("seed")
            if not isinstance(seed, int) or str(seed) != f.parent.name:
                raise SealError(f"{f}: result seed does not match its slot")
            want = arm_for_seed(seal1, seed)
            if r.get("arm", "main") != want:
                raise SealError(f"{f}: arm {r.get('arm')!r} but seed {seed} is sealed to arm {want!r}")
    if expected_sha is not None and set(expected_sha) != set(hashes):
        raise SealError(f"result files {sorted(hashes)} differ from launch-log outcomes {sorted(expected_sha)}")
    fd, apath = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w") as af:
            json.dump(attempts, af, default=str)  # the script sees ALL attempts, including failed/preempted ones
        p = subprocess.run([sys.executable, "-I", str(script), str(results_dir), apath],
                           capture_output=True, text=True, timeout=timeout)
    finally:
        os.unlink(apath)
    if p.returncode != 0:
        raise SealError(f"decision script failed: {p.stderr[-500:]}")
    out = json.loads(p.stdout)
    if out.get("verdict") not in VERDICTS:
        raise SealError(f"bad verdict {out.get('verdict')!r}")
    if out.get("n_results") != len(files):  # counts come from files, never from prose
        raise SealError(f"decision reported n_results={out.get('n_results')} but {len(files)} result files exist")
    out["runner"] = {"decision_sha256": seal1["decision"]["sha256"], "n_result_files": len(files),
                     "n_attempts": len(attempts), "harness_tree": seal2["harness_tree"], "result_sha256": hashes}
    return out
