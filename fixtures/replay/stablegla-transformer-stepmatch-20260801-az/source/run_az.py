#!/usr/bin/env python3
"""Campaign az shard runner -- step-matched transformer threshold probe.

Byte-for-byte campaign aw/ax's run_aw.py with ONE change: the ARMS tuple holds
the transformer only. See campaign.json "one_arm_rationale" -- the candidate's
pairs80 behaviour is sealed at 16x less compute and re-running it here would
double wall-clock to re-answer a settled question.
"""
import hashlib
import json
import math
import os
import pathlib

import data as D
from train import train_run

manifest = json.load(open("manifest.json"))
panel = manifest["panel"]
D.configure(**{k: v for k, v in panel.items() if k not in ("id", "gpu")})

ARMS = (("transformer", "transformer", "AAAAAAAA", None),)

rows = []
for seed in manifest["paired_init_data_seeds"]:
    for arm, arch, layout, mixer in ARMS:
        trajectory = []
        result = train_run(
            arch, budget=manifest["budget"], init_seed=seed, data_seed=seed,
            batch=manifest["batch"], device="cuda", d=manifest["d"],
            heads=manifest["heads"], hidden=manifest["hidden"], layout=layout,
            mixer_cls=mixer, no_amp=True,
            log=lambda line: trajectory.append(str(line)))
        result.update({
            "arm": arm, "panel": panel["id"],
            "protocol": "step-matched transformer threshold probe (one arm)",
            "training_log": trajectory,
            "eval_salt_sha256": manifest["sealed_development_salt_sha256"],
        })
        if not all(math.isfinite(v) for v in result.values()
                   if isinstance(v, float)):
            raise RuntimeError("non-finite value in result")
        rows.append(result)
        tmp = pathlib.Path("result.json.tmp")
        tmp.write_text(json.dumps({
            "manifest_sha256": hashlib.sha256(
                pathlib.Path("manifest.json").read_bytes()).hexdigest(),
            "results": rows}, allow_nan=False, indent=2) + "\n")
        os.replace(tmp, "result.json")
        print(f"{seed} {arm} recall {result['recall']:.4f} "
              f"long {result['recall_long']:.4f} "
              f"loss {result['final_loss']:.4f}", flush=True)
