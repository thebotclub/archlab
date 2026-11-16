#!/usr/bin/env python3
"""BUILD stage agent (Claude Agent SDK, headless) - runs in a gVisor pod on the archlab worker.
Inputs: env BUILD (JSON: workspace_url, workspace_sha256, harness_put_url, log_put_url, model,
small_model, max_turns, prompt) and ARCHLAB_LITELLM_KEY (budget-capped key; nothing else).
Output: harness.tar.gz + transcript, uploaded to presigned URLs. Never pushes anywhere else."""
import asyncio
import hashlib
import io
import json
import os
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

WS = Path("/work/ws")


def http(method, url, data=None, ctype="application/octet-stream"):
    for i in range(5):
        try:
            req = urllib.request.Request(url, data=data, method=method)
            if data is not None:
                req.add_header("Content-Type", ctype)
            with urllib.request.urlopen(req, timeout=300) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            if i == 4:
                raise
            print(f"[builder] {method} retry: {e}", file=sys.stderr)
            time.sleep(5 * (i + 1))


SYSTEM_APPEND = """
You are the BUILD agent of ArchLab Studio. You write an experiment harness that tests a sealed,
pre-registered hypothesis. The predictions and thresholds are ALREADY SEALED; you cannot change them
and you must not try to make the experiment come out any particular way. Your only job is a faithful,
correct, seeded, reproducible implementation of the plan in plan.json, following CONTRACT.md exactly.
Integrity rules:
- Never tune the experiment toward the predicted outcome. Never special-case seeds. Never leak
  evaluation targets into training or inputs. Never hard-code metric values.
- Implement --mutation and --arm faithfully: they are sensitivity checks that must be able to fail.
- Before finishing, run smoke mode for --arm main/trivial_control/null_arm and every --mutation, and
  check result.json each time. Fix errors. Keep smoke under 3 minutes.
- No network access, no pip installs, do not read environment variables.
- Write everything under ./harness/. Finish with a short summary of what you built.
"""


async def run_agent(cfg: dict) -> dict:
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, query

    os.environ["ANTHROPIC_BASE_URL"] = cfg["base_url"]
    os.environ["ANTHROPIC_AUTH_TOKEN"] = os.environ.pop("ARCHLAB_LITELLM_KEY")
    os.environ["ANTHROPIC_MODEL"] = cfg["model"]
    os.environ["ANTHROPIC_SMALL_FAST_MODEL"] = cfg.get("small_model", cfg["model"])
    os.environ["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    os.environ["DISABLE_TELEMETRY"] = "1"
    os.environ["DISABLE_AUTOUPDATER"] = "1"
    os.environ["HOME"] = "/tmp/home"
    Path("/tmp/home").mkdir(exist_ok=True)
    opts = ClaudeAgentOptions(
        cwd=str(WS), model=cfg["model"], max_turns=int(cfg.get("max_turns", 80)),
        tools=["Read", "Write", "Edit", "Bash", "Glob", "Grep"],
        allowed_tools=["Read", "Write", "Edit", "Bash", "Glob", "Grep"],
        permission_mode="bypassPermissions",
        system_prompt={"type": "preset", "preset": "claude_code", "append": SYSTEM_APPEND},
    )
    transcript, result = [], {}
    async for m in query(prompt=cfg["prompt"], options=opts):
        name = type(m).__name__
        if isinstance(m, ResultMessage):
            result = {"cost_usd": m.total_cost_usd, "turns": m.num_turns, "is_error": m.is_error,
                      "result": (m.result or "")[:4000]}
        transcript.append(f"--- {name}\n{str(m)[:3000]}")
    return {"result": result, "transcript": "\n".join(transcript)}


def main() -> int:
    cfg = json.loads(os.environ.pop("BUILD"))
    WS.mkdir(parents=True, exist_ok=True)
    blob = http("GET", cfg["workspace_url"])
    if hashlib.sha256(blob).hexdigest() != cfg["workspace_sha256"]:
        raise SystemExit("workspace hash mismatch")
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
        t.extractall(WS, filter="data")
    (WS / "harness").mkdir(exist_ok=True)
    t0 = time.time()
    try:
        out = asyncio.run(run_agent(cfg))
    except Exception as e:  # noqa: BLE001
        out = {"result": {"is_error": True, "error": f"{type(e).__name__}: {e}"}, "transcript": ""}
    out["result"]["wall_s"] = round(time.time() - t0)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for p in sorted((WS / "harness").rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc" and p.stat().st_size < 25_000_000:
                t.add(p, arcname=str(p.relative_to(WS / "harness")))
    http("PUT", cfg["harness_put_url"], buf.getvalue(), "application/gzip")
    http("PUT", cfg["log_put_url"], (json.dumps(out["result"]) + "\n\n" + out["transcript"]).encode(errors="replace"),
         "text/plain")
    print(json.dumps(out["result"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
