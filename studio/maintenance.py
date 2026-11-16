"""Scheduled maintenance (DBOS scheduled workflows on the core).
- every 10 min  gpu-sweep: delete IBM instances with no open lease (cost safety net) AND settle stale
                 open leases (stopped/deleted VMs, dead workflows, past timeout) through the same code path
                 the workflow uses, recording an outcome with evidence (review H7).
- every 10 min  health: alert the owner on anything that needs a human (review H8).
- hourly        ots-upgrade: Bitcoin-attested OpenTimestamps proofs -> ledger (pending file never overwritten).
- daily         digest + spend reconciliation against LiteLLM and IBM (review M12).
Failures RAISE so the scheduled workflow is recorded as failed, and they alert."""
import io
import json
from datetime import datetime, timedelta, timezone

import httpx
from dbos import DBOS

from . import alerts, compute, db, integrity, k8s, ledger_push
from .config import S, secret


# ---------------------------------------------------------------- gpu sweep
@DBOS.workflow()
def gpu_sweep(scheduled: datetime, context=None) -> None:
    sweep_step()


def _workflow_status(pid: str) -> str | None:
    try:
        r = db.q1("SELECT status FROM dbos.workflow_status WHERE workflow_uuid=%s", f"project-{pid}")
        return r["status"] if r else None
    except Exception:  # noqa: BLE001
        return None


def settle_spec(pid: str, seed: int, attempt: int) -> dict | None:
    s1, s2 = integrity.seal_doc(pid, "seal-1"), integrity.seal_doc(pid, "seal-2")
    if not s1 or not s2:
        return None
    from sealkit.schema import arm_for_seed
    base = f"projects/{pid}/runs/run/seed-{seed}-a{attempt}"
    return {"_result_key": f"{base}/result.json", "_boot_log_key": f"{base}/boot.log", "image_digest": s2["image_digest"],
            "harness_tree": s2["harness_tree"], "timeout_s": int(float(s1["compute"]["timeout_hours"]) * 3600),
            "arm": arm_for_seed(s1, seed) or "main", "seed": seed}


@DBOS.step()
def sweep_step() -> dict:
    from .workflow import record_outcome
    instances = compute.ibm_list()  # raises on API failure -> scheduled run recorded as failed + health alerts
    leases = db.q("SELECT * FROM studio.gpu_leases WHERE ended_at IS NULL")
    open_ids = {l["instance_id"] for l in leases if l["instance_id"]}
    now = datetime.now(timezone.utc)
    deleted, settled = [], []
    for inst in instances:
        name, iid = inst["name"], inst["id"]
        created = datetime.fromisoformat(inst["created_at"].replace("Z", "+00:00"))
        if name.startswith("al-") and iid not in open_ids and now - created > timedelta(minutes=15):
            compute.ibm_delete(iid)
            deleted.append(name)
            db.event(None, "warn", f"GPU sweep deleted orphan instance {name} ({iid})")
            alerts.send(f"GPU sweep deleted orphan instance {name}", key=f"orphan:{iid}")
    for lease in leases:
        age = now - lease["created_at"]
        wf = _workflow_status(lease["project_id"])
        timeout_s = int(lease["timeout_s"] or 6 * 3600)
        dead_wf = wf not in ("PENDING", "ENQUEUED", None)
        stuck = age > timedelta(seconds=timeout_s) + timedelta(hours=2)
        if not lease["instance_id"]:
            if age > timedelta(minutes=30):  # create never completed
                compute.finish_lease(lease["id"], "create_interrupted")
                settled.append(lease["id"])
            continue
        if not (dead_wf or stuck):
            st = compute.ibm_status(lease["instance_id"])
            if st["status"] not in ("stopped", "deleted", "failed") or age < timedelta(minutes=20):
                continue  # running, or the workflow will settle it within a minute
        spec = settle_spec(lease["project_id"], lease["seed"], lease["attempt"])
        if spec is None:
            compute.finish_lease(lease["id"], "sweep_no_seal")
            settled.append(lease["id"])
            continue
        poll = compute.settle_gpu(lease["id"], spec, grace_s=0 if (dead_wf or stuck) else 900)
        if not poll["done"] and (dead_wf or stuck):
            compute.finish_lease(lease["id"], "sweep_stuck")
            poll = {"done": True, "outcome": "provider_error",
                    "evidence": {"sweep": "lease past timeout+2h or workflow not running", "workflow": wf}}
        if poll["done"]:
            got = record_outcome(lease["project_id"], lease["seed"], lease["attempt"], spec, poll)
            settled.append(lease["id"])
            alerts.send(f"GPU sweep settled lease {lease['id']} ({lease['project_id']} seed {lease['seed']}): {got}",
                        key=f"settle:{lease['id']}")
    return {"deleted": deleted, "settled": settled}


# ---------------------------------------------------------------- OTS upgrade
@DBOS.workflow()
def ots_upgrade(scheduled: datetime, context=None) -> None:
    upgrade_step()


@DBOS.step()
def upgrade_step() -> dict:
    from opentimestamps.calendar import RemoteCalendar
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
    from opentimestamps.core.serialize import BytesDeserializationContext, StreamSerializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile

    rows = db.q("""SELECT s.project_id, s.stage FROM studio.seals s
                   JOIN studio.seal_pushes p USING (project_id, stage)
                   LEFT JOIN studio.ots_upgrades u ON u.project_id=s.project_id AND u.stage=s.stage
                   WHERE p.at < now() - interval '3 hours' AND u.project_id IS NULL""")
    done = []
    for row in rows:
        pid, stage = row["project_id"], row["stage"]
        btc_path = f"projects/{pid}/{stage}.btc.ots"
        raw = ledger_push.read_file(f"projects/{pid}/{stage}.ots")
        if raw is None:
            continue
        dtf = DetachedTimestampFile.deserialize(BytesDeserializationContext(raw))
        changed = False
        for sub_msg, att in list(dtf.timestamp.all_attestations()):
            if isinstance(att, PendingAttestation):
                try:
                    upgraded = RemoteCalendar(att.uri).get_timestamp(sub_msg, timeout=20)
                except Exception:  # noqa: BLE001 - not confirmed yet
                    continue
                for ts in _find(dtf.timestamp, sub_msg):
                    ts.merge(upgraded)
                    changed = True
        has_btc = any(isinstance(a, BitcoinBlockHeaderAttestation) for _, a in dtf.timestamp.all_attestations())
        if not (changed and has_btc):
            continue
        buf = io.BytesIO()
        dtf.serialize(StreamSerializationContext(buf))
        sha = ledger_push.commit_files({btc_path: buf.getvalue()}, f"ots: bitcoin-attested proof for {pid} {stage}")
        db.event(pid, "seal", f"{stage}: OpenTimestamps proof is now Bitcoin-attested ({btc_path}, ledger {sha[:10]})")
        db.q("INSERT INTO studio.ots_upgrades(project_id, stage, path, ledger_commit) VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING",
             pid, stage, btc_path, sha)
        done.append(btc_path)
    return {"upgraded": done}


def _find(ts, msg):
    if ts.msg == msg:
        yield ts
    for _, sub in ts.ops.items():
        yield from _find(sub, msg)


# ---------------------------------------------------------------- health (H8)
@DBOS.workflow()
def health(scheduled: datetime, context=None) -> None:
    health_step()


def _month_key() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _strike(key: str, failed: bool) -> int:
    """Consecutive-failure counter for checks that can blip (one k8s API 429, a DB pod restarting):
    a studio.alerts row 'strike:<key>' that is NEVER sent (last_sent = time of the latest strike, not a
    delivery). A strike older than STRIKE_WINDOW starts a new streak, so failures separated by runs
    that never reached the check do not add up. Never raises: returns 1 if the counter can't be written."""
    try:
        if not failed:
            db.q("UPDATE studio.alerts SET count = 0 WHERE key=%s AND count <> 0", f"strike:{key}")
            return 0
        row = db.q1("""INSERT INTO studio.alerts(key, last_sent, count, last_text) VALUES (%s, now(), 1, 'strike')
                       ON CONFLICT (key) DO UPDATE SET
                         count = CASE WHEN studio.alerts.last_sent > now() - make_interval(secs => %s)
                                      THEN studio.alerts.count + 1 ELSE 1 END,
                         last_sent = now()
                       RETURNING count""", f"strike:{key}", STRIKE_WINDOW_S)
        return int(row["count"]) if row else 1
    except Exception:  # noqa: BLE001 - a failing counter must not abort the health run (heartbeat!)
        return 0 if not failed else 1


STRIKES = 2  # infrastructure read failures page only when they repeat on consecutive health runs
STRIKE_WINDOW_S = 25 * 60
LLM_TROUBLE_N = 4  # failed model tries per hour before paging (one call exhausting every tier is 3)  # health runs every 10 min: a strike older than this is not "the previous run"


@DBOS.step()
def health_step() -> list[str]:
    fired = []

    def alert(text, key, every_h=6.0):
        if alerts.send(text, key=key, every_h=every_h):
            fired.append(key)

    def flaky(ok: bool, text: str, key: str, every_h: float) -> None:
        if _strike(key, not ok) >= STRIKES:
            alert(f"{text} ({STRIKES}+ health runs in a row)", key, every_h)

    # workflows that ended badly (project + maintenance)
    try:
        for r in db.q("""SELECT workflow_uuid, name, status, application_version FROM dbos.workflow_status
                         WHERE status IN ('ERROR','CANCELLED','MAX_RECOVERY_ATTEMPTS_EXCEEDED')
                           AND created_at > (extract(epoch from now() - interval '7 days') * 1000)"""):
            pid = r["workflow_uuid"].removeprefix("project-")
            if r["status"] == "ERROR" and pid != r["workflow_uuid"] and db.q1(
                    "SELECT 1 FROM studio.alerts WHERE key=%s", f"wf-error:{pid}"):
                continue  # the workflow already paged its own ERROR (step_fail): one alert per failure
            alert(f"workflow {r['workflow_uuid']} ({r['name']}) is {r['status']}", f"wf:{r['workflow_uuid']}:{r['status']}", 24 * 30)
        from .main import WORKFLOW_VERSION
        for r in db.q("""SELECT workflow_uuid, application_version FROM dbos.workflow_status
                         WHERE status IN ('PENDING','ENQUEUED') AND application_version <> %s""", WORKFLOW_VERSION):
            alert(f"workflow {r['workflow_uuid']} is in flight on old version {r['application_version']} and will not "
                  f"resume on {WORKFLOW_VERSION}: migrate or fork it (RUNBOOK)", f"wfver:{r['workflow_uuid']}", 24)
        _strike("health:dbos", False)
    except Exception as e:  # noqa: BLE001
        flaky(False, f"health: cannot read DBOS workflow status: {e}", "health:dbos", 6)
    # gates waiting > 12 h
    for p in db.q("SELECT id, title, updated_at FROM studio.projects WHERE status='waiting_gate' AND updated_at < now() - interval '12 hours'"):
        alert(f"project {p['id']} ({p['title'][:60]}) has waited for your approval since {p['updated_at']:%d %b %H:%M} UTC",
              f"gate:{p['id']}", 12)
    # projects paused on a model outage: the park alert can be missed, so remind like the gate
    for p in db.q("SELECT id, title, updated_at FROM studio.projects WHERE status='paused' AND updated_at < now() - interval '12 hours'"):
        alert(f"project {p['id']} ({p['title'][:60]}) has been paused (model unavailable) since "
              f"{p['updated_at']:%d %b %H:%M} UTC: press Resume once the gateway is healthy", f"paused-remind:{p['id']}", 12)
    # leases past their timeout
    for l in db.q("""SELECT id, project_id, seed, created_at, timeout_s FROM studio.gpu_leases WHERE ended_at IS NULL
                     AND created_at < now() - make_interval(secs => coalesce(timeout_s, 21600) + 3600)"""):
        alert(f"GPU lease {l['id']} ({l['project_id']} seed {l['seed']}) is past its timeout", f"lease-old:{l['id']}", 3)
    # spend thresholds (once per threshold per month)
    for kind, cap in (("gpu", S.month_gpu_cap_usd), ("llm", S.month_llm_cap_usd)):
        spent = db.month_spend(kind)
        for pct in (50, 80, 100):
            if spent >= cap * pct / 100:
                alert(f"{kind.upper()} spend this month is ${spent:.2f}, {pct}% of the ${cap:.0f} envelope",
                      f"spend:{kind}:{pct}:{_month_key()}", 24 * 40)
    # WAL archiving
    try:
        a = db.q1("SELECT failed_count, last_failed_time, last_archived_time FROM pg_stat_archiver")
        failing = bool(a and a["last_failed_time"] and (a["last_archived_time"] is None
                                                        or a["last_failed_time"] > a["last_archived_time"]))
        flaky(not failing, f"Postgres WAL archiving is failing (last failure {a and a['last_failed_time']})", "backup:wal", 3)
        _strike("health:archiver", False)
    except Exception as e:  # noqa: BLE001
        flaky(False, f"health: cannot read pg_stat_archiver: {e}", "health:archiver", 24)
    # base backups (CNPG Backup objects) and the monthly restore drill (ConfigMap written by the drill job)
    try:
        bl = k8s.get(f"/apis/postgresql.cnpg.io/v1/namespaces/{S.namespace}/backups") or {"items": []}
        done = sorted((b["status"].get("stoppedAt") for b in bl["items"]
                       if b.get("status", {}).get("phase") == "completed" and b["status"].get("stoppedAt")), reverse=True)
        if not done or datetime.fromisoformat(done[0].replace("Z", "+00:00")) < datetime.now(timezone.utc) - timedelta(hours=30):
            alert(f"no completed database base backup in the last 30 h (latest: {done[0] if done else 'none'})", "backup:base", 12)
        failed = [b["metadata"]["name"] for b in bl["items"] if b.get("status", {}).get("phase") == "failed"
                  and b["metadata"].get("creationTimestamp", "") > (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()]
        if failed:
            alert(f"database backup(s) failed: {failed}", "backup:failed:" + ",".join(failed), 24)
        cm = k8s.get(f"/api/v1/namespaces/{S.namespace}/configmaps/archlab-drill-result")
        d = (cm or {}).get("data", {})
        last_ok = d.get("last_success")
        if d.get("last_status") == "failed":
            alert(f"monthly restore drill FAILED: {d.get('detail', '')[:300]}", f"drill:failed:{d.get('last_run')}", 24 * 7)
        elif not last_ok or datetime.fromisoformat(last_ok) < datetime.now(timezone.utc) - timedelta(days=35):
            alert(f"no successful restore drill in 35 days (last: {last_ok or 'never'})", "drill:stale", 24 * 3)
        _strike("health:backup", False)
    except Exception as e:  # noqa: BLE001
        flaky(False, f"health: cannot read backup/drill status: {e}", "health:backup", 12)
    # model gateway trouble (C1/H1 review): llm.chat writes one event per failed (model, budget) try -
    # truncated, or unreachable/5xx after its transport retries - so connect errors count too
    try:
        bad = db.q1("""SELECT count(*) FILTER (WHERE data->>'llm_failure' = 'truncated') AS truncated,
                              count(*) FILTER (WHERE data->>'llm_failure' = 'unavailable') AS failed
                       FROM studio.events WHERE at > now() - interval '1 hour' AND data ? 'llm_failure'""")
        if bad and (bad["truncated"] + bad["failed"]) >= LLM_TROUBLE_N:
            usd = db.q1("""SELECT coalesce(sum(usd), 0) AS usd FROM studio.spend WHERE kind='llm'
                           AND at > now() - interval '1 hour' AND (detail->>'finish' = 'length'
                           OR detail->>'cost_source' LIKE 'estimate-%%')""")
            alert(f"model gateway trouble in the last hour: {bad['truncated']} truncated and {bad['failed']} "
                  f"unavailable model tries (${float((usd or {}).get('usd') or 0):.2f} spent without a usable reply)",
                  "llm:trouble", 6)
    except Exception as e:  # noqa: BLE001
        flaky(False, f"health: cannot read model failures: {e}", "health:llm", 12)
    # OTS proofs stuck pending
    for r in db.q("""SELECT s.project_id, s.stage FROM studio.seals s JOIN studio.seal_pushes p USING (project_id, stage)
                     LEFT JOIN studio.ots_upgrades u USING (project_id, stage)
                     WHERE u.project_id IS NULL AND p.at < now() - interval '24 hours'"""):
        alert(f"OpenTimestamps proof for {r['project_id']} {r['stage']} is not Bitcoin-attested after 24 h",
              f"ots:{r['project_id']}:{r['stage']}", 24)
    # core restart loop
    n = db.q1("SELECT count(*) AS n FROM studio.boots WHERE at > now() - interval '30 minutes'")["n"]
    if n >= 3:
        alert(f"archlab-core restarted {n} times in 30 minutes", "core:restarts", 1)
    alerts.heartbeat()  # watched from outside the cluster by tools/deadman.sh on dev (review 2 N-M5)
    return fired


# ---------------------------------------------------------------- daily digest + reconciliation (M12)
@DBOS.workflow()
def daily(scheduled: datetime, context=None) -> None:
    daily_step()


def _litellm_key_spend() -> float | None:
    try:
        r = httpx.get(f"{S.litellm_base}/key/info", headers={"Authorization": f"Bearer {secret('ARCHLAB_LITELLM_KEY')}"},
                      timeout=30)
        r.raise_for_status()
        info = r.json().get("info", r.json())
        return float(info.get("spend")) if info.get("spend") is not None else None
    except Exception:  # noqa: BLE001
        return None


def _ibm_month_usd() -> float | None:
    """Month-to-date IBM VPC cost for the archlab resource group (needs the Billing Viewer role)."""
    try:
        acct = secret("ARCHLAB_IBM_ACCOUNT_ID")
        month = datetime.now(timezone.utc).strftime("%Y-%m")
        r = httpx.get(f"https://billing.cloud.ibm.com/v4/accounts/{acct}/resource_groups/{S.require('ibm_resource_group')}/usage/{month}",
                      headers={"Authorization": f"Bearer {compute._ibm_token()}"}, timeout=60)
        r.raise_for_status()
        return float(sum(res.get("billable_cost", 0) for res in r.json().get("resources", [])))
    except Exception:  # noqa: BLE001
        return None


@DBOS.step()
def daily_step() -> dict:
    tol = S.reconcile_tolerance
    ours_llm_total = float(db.q1("SELECT coalesce(sum(usd),0) AS s FROM studio.spend WHERE kind='llm'")["s"])
    key_spend = _litellm_key_spend()
    notes = []
    if key_spend is None:
        notes.append("LiteLLM key spend unavailable")
    elif key_spend > 0 and abs(key_spend - ours_llm_total) / key_spend > tol and abs(key_spend - ours_llm_total) > 5:
        # the key's spend covers the core's calls; builder calls use a separate key
        alerts.send(f"LLM spend drift: we recorded ${ours_llm_total:.2f} (core calls), LiteLLM key reports ${key_spend:.2f}",
                    key=f"reconcile:llm:{datetime.now(timezone.utc):%Y-%m-%d}", every_h=20)
    ibm = _ibm_month_usd()
    ours_gpu = db.q1("""SELECT coalesce(sum(usd),0) AS s FROM studio.spend WHERE kind='gpu'
                        AND at >= date_trunc('month', now())""")["s"]
    if ibm is None:
        notes.append("IBM billing unavailable (needs Billing Viewer on the archlab-studio service ID + ARCHLAB_IBM_ACCOUNT_ID)")
    elif ibm > 0 and abs(ibm - float(ours_gpu)) / ibm > tol and abs(ibm - float(ours_gpu)) > 5:
        alerts.send(f"GPU spend drift: we recorded ${float(ours_gpu):.2f} this month, IBM billing shows ${ibm:.2f}",
                    key=f"reconcile:gpu:{datetime.now(timezone.utc):%Y-%m-%d}", every_h=20)
    # digest
    counts = {r["status"]: r["n"] for r in db.q("SELECT status, count(*) AS n FROM studio.projects GROUP BY 1")}
    cal = db.q("""SELECT model, count(*) AS n, round(avg(passed::int)::numeric, 2) AS rate FROM studio.calibration
                  WHERE at > now() - interval '90 days' GROUP BY 1 ORDER BY 1""")
    open_leases = db.q1("SELECT count(*) AS n FROM studio.gpu_leases WHERE ended_at IS NULL")["n"]
    text = (f"daily digest: projects {json.dumps(counts)}; spend this month GPU ${db.month_spend('gpu'):.2f}/{S.month_gpu_cap_usd:.0f}, "
            f"models ${db.month_spend('llm'):.2f}/{S.month_llm_cap_usd:.0f}; open GPU leases {open_leases}; reviewer calibration "
            + (", ".join(f"{c['model'].split('/')[-1]} {c['rate']} (n={c['n']})" for c in cal) or "no data")
            + (f"; notes: {'; '.join(notes)}" if notes else ""))
    alerts.send(text, key=f"digest:{datetime.now(timezone.utc):%Y-%m-%d}", every_h=20)
    return {"llm_key_spend": key_spend, "ibm_month": ibm, "notes": notes}


def apply() -> None:
    """Called once after DBOS.launch(): create or replace the maintenance schedules."""
    DBOS.apply_schedules([
        {"schedule_name": "gpu-sweep", "workflow_fn": gpu_sweep, "schedule": "*/10 * * * *"},
        {"schedule_name": "health", "workflow_fn": health, "schedule": "5-59/10 * * * *"},
        {"schedule_name": "ots-upgrade", "workflow_fn": ots_upgrade, "schedule": "17 * * * *"},
        {"schedule_name": "daily", "workflow_fn": daily, "schedule": "0 22 * * *"},  # 08:00/09:00 AEST
    ])
