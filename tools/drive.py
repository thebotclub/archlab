"""Operator driver: uses the app's own HTTP endpoints with a scoped API token (Authorization: Bearer).
Runs inside the archlab-core pod, started by tools/drive.sh. The token arrives as the first line of stdin and
is handed to this script in memory (global OPERATOR_TOKEN); it is never written to a file in the pod.
  new [--parent PID | --unrelated REASON] <mode> <visibility> <gpu_budget> <hypothesis...>
  gate <pid> approve|revise|reject [note]
  resume <pid>            (a project paused because the model gateway stayed unavailable)
  status [pid]
Tokens: `python -m studio.main api-token EMAIL operate DAYS` (create + gate) or `... read DAYS` (status only).
Publishing, resolving and retracting need the owner's browser session; tokens cannot do them.
"""
import re
import sys

import httpx

from studio import db

TOKEN = globals().pop("OPERATOR_TOKEN", "") or ""
assert TOKEN.startswith("alt_"), "no API token on stdin (see tools/drive.sh)"
c = httpx.Client(base_url="http://127.0.0.1:8080", follow_redirects=False, timeout=60,
                 headers={"Authorization": f"Bearer {TOKEN}"})
del TOKEN
cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "new":
    extra = {}
    if args and args[0] == "--parent":
        extra = {"family_decision": f"same:{args[1]}"}
        args = args[2:]
    elif args and args[0] == "--unrelated":
        extra = {"family_decision": "unrelated", "unrelated_reason": args[1]}
        args = args[2:]
    mode, vis, gpu, hyp = args[0], args[1], args[2], " ".join(args[3:])
    r = c.post("/projects", data={"hypothesis": hyp, "visibility": vis, "gpu_budget": gpu, "mode": mode, **extra})
    if r.status_code == 409:
        print("NOT created: similar earlier projects. Re-run with --parent PID or --unrelated 'reason (20+ chars)':")
        for pid, title in re.findall(r'value="same:([^"]+)"[^>]*> Same family as <a[^>]*>[^<]*</a>: ([^<]*)', r.text):
            print(f"  {pid}  {title.strip()[:100]}")
    else:
        print("created", r.status_code, r.headers.get("location"))
elif cmd == "gate":
    r = c.post(f"/p/{args[0]}/gate", data={"decision": args[1], "note": " ".join(args[2:])})
    print("gate", r.status_code, r.headers.get("location"))
elif cmd == "resume":
    r = c.post(f"/p/{args[0]}/resume", data={})
    print("resume", r.status_code, r.headers.get("location"))
elif cmd == "status":
    rows = db.q("SELECT id, title, mode, stage, status, verdict FROM studio.projects " +
                ("WHERE id=%s " if args else "") + "ORDER BY created_at", *args)
    for p in rows:
        print(f"{p['id']} {p['status']:<13} {p['stage']:<7} {p['verdict'] or '-':<18} {p['mode'][:22]:<22} {p['title'][:60]}")
        if args:
            for e in db.q("SELECT at, stage, kind, message FROM studio.events WHERE project_id=%s ORDER BY id", p["id"]):
                print(f"   {e['at']:%H:%M:%S} {e['stage'] or '':<7} {e['kind']:<5} {e['message'][:260]}")
    page = c.get(f"/p/{args[0]}" if args else "/")
    print("page", page.status_code, len(page.text), "bytes;", ", ".join(re.findall(r"<h1>([^<]{0,60})", page.text)[:1]))
else:
    raise SystemExit(__doc__)
