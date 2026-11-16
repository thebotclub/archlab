"""Compute pools.
cpu: a gVisor Job on the archlab worker (free; small experiments, smoke runs, mutation checks).
     Egress only via the archlab egress proxy (GCS only); the harness itself gets no proxy (no network).
ibm: one IBM VPC spot VM per job (1x L40S), created with a pinned image + cloud-init, no inbound access,
     no credentials (presigned URLs only); the harness container runs with --network none. Powered off by
     the job and deleted by the studio.
Spend is reserved (under an advisory lock, in the same transaction as the lease row) before any VM is
created and refused past the project or monthly cap (review M12).

2026-11-11 review: H2 (CPU jobs run the SEALED image; the image actually used is observed), H7 (one
`settle_gpu` used by the workflow poll AND the maintenance sweep; launches are idempotent), L3 (infra
failures need real evidence), L4 (job names carry a project hash; collisions are detected)."""
import base64
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from . import db, k8s, objstore
from .config import S, secret

RUNNER = (Path(__file__).resolve().parent.parent / "runtime" / "runner.py").read_text()
RUNNER_SHA256 = hashlib.sha256(RUNNER.encode()).hexdigest()  # sealed in Seal-2, re-checked at launch (review 2 N-M2)
# Presigned URLs live only as long as the job can (review 2 N-L1): timeout + 3 h, capped at 7 days.
def _ttl(timeout_s: int) -> int:
    return min(int(timeout_s) + 3 * 3600, 7 * 86400 - 60)
IBM_V = "version=2026-07-15&generation=2"
INFRA_MARKERS = ("NVIDIA_DRIVER_NOT_LOADED", "INFRA_FAIL")


class Refused(RuntimeError):
    pass


# ---------------------------------------------------------------- job specs
def job_spec(project_id: str, *, harness_key: str, harness_sha: str, harness_tree: str, image_digest: str,
             seed: int, attempt: int, scale: str, mutation: str, arm: str, timeout_s: int, tag: str,
             eval_salt: int | None = None) -> dict:
    base = f"projects/{project_id}/runs/{tag}/seed-{seed}-a{attempt}"
    ttl = _ttl(timeout_s)
    spec = {
        "harness_url": objstore.presign_get(harness_key, ttl),
        "harness_sha256": harness_sha, "harness_tree": harness_tree, "image_digest": image_digest,
        "seed": seed, "attempt": attempt, "scale": scale, "mutation": mutation, "arm": arm, "timeout_s": timeout_s,
        "result_put_url": objstore.presign_put(f"{base}/result.json", ttl, "application/json"),
        "log_put_url": objstore.presign_put(f"{base}/log.txt", ttl, "text/plain"),
        "boot_log_put_url": objstore.presign_put(f"{base}/boot.log", ttl, "text/plain"),
        "_result_key": f"{base}/result.json", "_log_key": f"{base}/log.txt", "_boot_log_key": f"{base}/boot.log",
    }
    if eval_salt is not None:  # M5: only full-scale RUN jobs ever see the hidden salt
        spec["eval_salt"] = int(eval_salt)
    return spec


def public_spec(spec: dict) -> dict:
    return {k: v for k, v in spec.items() if not k.startswith("_")}


def read_result_bytes(spec: dict) -> bytes | None:
    try:
        return objstore.get(spec["_result_key"])
    except Exception:  # noqa: BLE001
        return None


def read_result(spec: dict) -> dict | None:
    b = read_result_bytes(spec)
    try:
        return json.loads(b) if b is not None else None
    except ValueError:
        return {"status": "failed", "error": "result.json is not valid JSON"}


def _digest(ref: str | None) -> str | None:
    if not ref or "@sha256:" not in ref and not ref.startswith("sha256:"):
        return None
    return "sha256:" + ref.rsplit("sha256:", 1)[1]


def image_matches(observed: str | None, sealed: str) -> bool:
    return _digest(observed) is not None and _digest(observed) == _digest(sealed)


# ---------------------------------------------------------------- cpu pool
def cpu_job_name(project_id: str, tag: str, seed: int, attempt: int) -> str:
    h = hashlib.sha256(project_id.encode()).hexdigest()[:6]
    raw = f"al-{h}{project_id[-4:]}-{tag}-{seed % 100000}-{attempt}".lower().replace("_", "-")
    return raw[:63].rstrip("-")


def job_labels(project_id: str, tag: str, seed: int, attempt: int, kind: str) -> dict:
    return {"archlab.thebot.club/kind": kind, "archlab.thebot.club/project": project_id,
            "archlab.thebot.club/tag": tag[:63], "archlab.thebot.club/seed": str(seed),
            "archlab.thebot.club/attempt": str(attempt)}


def dispatch_cpu(name: str, spec: dict, *, project_id: str, tag: str, cpu: str = "2", memory: str = "6Gi",
                 inline_runner: bool = False) -> None:
    """H2: the pod runs exactly the image named in the spec (= Seal-2's image for RUN jobs). For images that
    don't ship runner.py (the pinned GPU image, used for CHECK of GPU projects) the sealed runner is passed in."""
    env = {"JOB": json.dumps(public_spec(spec)), **k8s.PROXY_ENV_RUN}
    command = ["python", "/opt/archlab/runner.py"]
    if inline_runner:
        env["RUNNER_PY_B64"] = base64.b64encode(RUNNER.encode()).decode()
        command = ["python", "-c", "import base64,os;exec(compile(base64.b64decode(os.environ.pop('RUNNER_PY_B64')),'runner.py','exec'))"]
    m = k8s.worker_job(name, image=spec["image_digest"], command=command,
                       env=env, cpu=cpu, memory=memory,
                       deadline_s=int(spec["timeout_s"]) + 900,
                       labels=job_labels(project_id, tag, spec["seed"], spec.get("attempt", 1), "run"))
    k8s.create_job(m)


def settle_cpu(name: str, spec: dict) -> dict:
    """-> {"done": False} or {"done": True, "outcome", "evidence", "observed_image"}"""
    res = read_result_bytes(spec)
    st = k8s.job_status(name)
    observed = k8s.job_image_id(name)
    if res is not None:
        if observed and not image_matches(observed, spec["image_digest"]):
            return {"done": True, "outcome": "provider_error", "observed_image": observed,
                    "evidence": {"image_mismatch": {"sealed": spec["image_digest"], "observed": observed}}}
        try:
            ok = json.loads(res).get("status") == "ok"
        except ValueError:
            ok = False
        return {"done": True, "outcome": "ok" if ok else "failed", "evidence": None, "observed_image": observed}
    if st["state"] == "missing" or st["state"] == "failed":
        reason = st.get("reason") or ""
        if reason == "DeadlineExceeded":  # L3: the harness ran out of time - a result, not an infra failure
            return {"done": True, "outcome": "failed", "evidence": None, "observed_image": observed,
                    "synthetic_result": {"status": "failed", "error": "job deadline exceeded"}}
        pod = k8s.job_pod_failure(name)
        if pod.get("oom"):
            return {"done": True, "outcome": "oom", "evidence": {"k8s": st, "pod": pod}, "observed_image": observed}
        if st["state"] == "missing" or pod.get("evicted") or pod.get("node_lost"):
            return {"done": True, "outcome": "node_lost", "evidence": {"k8s": st, "pod": pod}, "observed_image": observed}
        return {"done": True, "outcome": "failed", "evidence": None, "observed_image": observed,
                "synthetic_result": {"status": "failed", "error": f"job failed without a result ({reason or 'no reason'})"}}
    return {"done": False}


# ---------------------------------------------------------------- ibm pool
_tok: dict = {}


def _ibm_token() -> str:
    if _tok.get("exp", 0) > time.time() + 300:
        return _tok["t"]
    r = httpx.post("https://iam.cloud.ibm.com/identity/token", timeout=30,
                   data={"grant_type": "urn:ibm:params:oauth:grant-type:apikey", "apikey": secret("ARCHLAB_IBM_APIKEY")})
    r.raise_for_status()
    d = r.json()
    _tok.update(t=d["access_token"], exp=time.time() + int(d.get("expires_in", 3600)))
    return _tok["t"]


def _ibm(method: str, path: str, **kw) -> httpx.Response:
    sep = "&" if "?" in path else "?"
    return httpx.request(method, f"https://{S.ibm_region}.iaas.cloud.ibm.com/v1{path}{sep}{IBM_V}",
                         headers={"Authorization": f"Bearer {_ibm_token()}"}, timeout=60, **kw)


CLOUD_INIT = r"""#cloud-config
write_files:
  - path: /opt/archlab/runner.py
    permissions: '0755'
    encoding: b64
    content: __RUNNER_B64__
  - path: /opt/archlab/job.json
    permissions: '0600'
    encoding: b64
    content: __JOB_B64__
  - path: /opt/archlab/go.sh
    permissions: '0755'
    content: |
      #!/bin/bash
      set -u
      exec > /var/log/archlab-go.log 2>&1
      echo "start $(date -u +%FT%TZ)"
      J=/opt/archlab/job.json
      jf() { python3 -c "import json,sys;print(json.load(open('$J'))[sys.argv[1]])" "$1"; }
      put() { python3 -c "import urllib.request as u,sys;r=u.Request(sys.argv[1],data=open(sys.argv[2],'rb').read(),method='PUT');r.add_header('Content-Type',sys.argv[3]);u.urlopen(r,timeout=120)" "$1" "$2" "$3"; }
      upload_log() { put "$(jf boot_log_put_url)" /var/log/archlab-go.log text/plain || true; }
      infra() { echo "INFRA_FAIL $1"; upload_log; sync; poweroff; exit 3; }
      trap upload_log EXIT
      # hard wall-clock limit: power off no matter what
      ( sleep __WALL__; echo "INFRA_FAIL wall_limit"; upload_log; poweroff ) &
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -q || infra apt_update
      apt-get install -yq linux-headers-$(uname -r) docker.io curl ca-certificates gnupg || infra apt_base
      # driver modules must match the RUNNING kernel: precompiled signed modules first, DKMS fallback
      K=$(uname -r)
      apt-get install -yq linux-modules-nvidia-580-server-open-$K nvidia-headless-no-dkms-580-server-open nvidia-utils-580-server \
        || apt-get install -yq nvidia-headless-580-server-open nvidia-utils-580-server || infra nvidia_packages
      modprobe nvidia || true
      nvidia-smi || { echo "NVIDIA_DRIVER_NOT_LOADED"; upload_log; sync; poweroff; exit 3; }
      curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey | gpg --dearmor -o /usr/share/keyrings/nvidia-ct.gpg || infra nvct_key
      curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
        | sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-ct.gpg] https://#' > /etc/apt/sources.list.d/nvidia-ct.list
      apt-get update -q && apt-get install -yq nvidia-container-toolkit || infra nvct_install
      nvidia-ctk runtime configure --runtime=docker && systemctl restart docker || infra docker_runtime
      docker pull __IMAGE__ || infra docker_pull
      mkdir -p /opt/work/out
      # the host fetches the harness; the experiment container gets NO network (review M2)
      python3 -c "import urllib.request as u,sys;open('/opt/work/harness.tar.gz','wb').write(u.urlopen(sys.argv[1],timeout=300).read())" "$(jf harness_url)" || infra harness_fetch
      OBS=$(docker image inspect --format '{{index .RepoDigests 0}}' __IMAGE__ 2>/dev/null)
      docker run --rm --gpus all --network none -v /opt/archlab:/opt/archlab:ro -v /opt/work:/work \
        -e RUNNER_WORK=/work -e RUNNER_OFFLINE=1 __IMAGE__ python /opt/archlab/runner.py /opt/archlab/job.json
      rc=$?
      echo "CONTAINER_EXIT rc=$rc $(date -u +%FT%TZ)"
      if [ -s /opt/work/result.json ]; then
        python3 -c "import json,sys;p='/opt/work/result.json';d=json.load(open(p));d['observed_image']=sys.argv[1];json.dump(d,open(p,'w'))" "$OBS"
        put "$(jf log_put_url)" /opt/work/log.txt text/plain || true
        put "$(jf result_put_url)" /opt/work/result.json application/json || infra result_upload
      elif [ "$rc" = "137" ]; then
        echo "INFRA_FAIL oom_killed"
      fi
      upload_log
      sync; poweroff
runcmd:
  - [bash, /opt/archlab/go.sh]
"""


def gpu_reservation(timeout_s: int) -> float:
    """M12: reserve for the full VM wall (timeout + 1 h) plus the poll cutoff margin (+0.5 h)."""
    return round((timeout_s / 3600 + 1.5) * S.ibm_rate_usd_h, 2)


def _reserve_and_record(project_id: str, seed: int, attempt: int, timeout_s: int) -> tuple[int, float]:
    """Concurrency + budget checks and the lease/reservation rows in ONE transaction under an advisory
    lock, so two workflows can't both pass the check (review M12)."""
    est = gpu_reservation(timeout_s)
    with db.tx() as c:
        c.execute("SELECT pg_advisory_xact_lock(hashtext('archlab-gpu-reserve'))")
        n = c.execute("SELECT count(*) AS n FROM studio.gpu_leases WHERE ended_at IS NULL").fetchone()["n"]
        if n >= S.ibm_max_concurrent:
            raise Refused("GPU concurrency limit reached")
        p = c.execute("SELECT gpu_budget_usd FROM studio.projects WHERE id=%s", (project_id,)).fetchone()
        spent = c.execute(db.GPU_SPEND_SQL + " WHERE project_id=%s", (project_id,)).fetchone()["s"]
        if float(spent) + est > float(p["gpu_budget_usd"]):
            raise Refused(f"project GPU budget ${p['gpu_budget_usd']} would be exceeded (reservation ${est})")
        month = c.execute(db.GPU_SPEND_SQL + " WHERE at >= date_trunc('month', now())").fetchone()["s"]
        if float(month) + est > S.month_gpu_cap_usd:
            raise Refused(f"monthly GPU envelope ${S.month_gpu_cap_usd:.0f} would be exceeded")
        lease = c.execute("""INSERT INTO studio.gpu_leases(project_id, seed, attempt, provider, profile, rate_usd_h,
                                                           timeout_s, reserved_usd)
                             VALUES (%s,%s,%s,'ibm',%s,%s,%s,%s) RETURNING id""",
                          (project_id, seed, attempt, S.ibm_profile, S.ibm_rate_usd_h, timeout_s, est)).fetchone()["id"]
        c.execute("INSERT INTO studio.spend(project_id, kind, usd, detail) VALUES (%s,'gpu_reserved',%s,%s)",
                  (project_id, est, json.dumps({"lease": lease})))
    return lease, est


def find_open_lease(project_id: str, seed: int, attempt: int) -> dict | None:
    return db.q1("""SELECT * FROM studio.gpu_leases WHERE project_id=%s AND seed=%s AND attempt=%s AND ended_at IS NULL
                    ORDER BY id DESC LIMIT 1""", project_id, seed, attempt)


def dispatch_ibm(project_id: str, name: str, spec: dict, *, seed: int, attempt: int) -> int:
    """Idempotent: an open lease for (project, seed, attempt) with an instance is reused (H7)."""
    old = find_open_lease(project_id, seed, attempt)
    if old and old["instance_id"]:
        return old["id"]
    if old:  # crashed between lease insert and VM create: nothing was created, release it
        _end_lease(old["id"], "create_interrupted", float(old["reserved_usd"] or 0), 0)
    # deployment-only IDs: fail before any money is reserved if the deployment does not provide them
    vpc, image, rgroup, subnet = (S.require(k) for k in ("ibm_vpc", "ibm_image", "ibm_resource_group", "ibm_subnet"))
    lease_id, est = _reserve_and_record(project_id, seed, attempt, int(spec["timeout_s"]))
    wall = int(spec["timeout_s"]) + 3600
    ud = (CLOUD_INIT.replace("__RUNNER_B64__", base64.b64encode(RUNNER.encode()).decode())
          .replace("__JOB_B64__", base64.b64encode(json.dumps(public_spec(spec)).encode()).decode())
          .replace("__IMAGE__", spec["image_digest"]).replace("__WALL__", str(wall)))
    body = {
        "name": name[:63], "profile": {"name": S.ibm_profile}, "zone": {"name": S.ibm_zone},
        "vpc": {"id": vpc}, "image": {"id": image}, "resource_group": {"id": rgroup},
        "primary_network_interface": {"subnet": {"id": subnet}},
        "boot_volume_attachment": {"delete_volume_on_instance_delete": True,
                                   "volume": {"name": f"{name[:50]}-boot", "capacity": 150,
                                              "profile": {"name": "general-purpose"}}},
        "availability": {"class": "spot"},
        "availability_policy": {"preemption": "stop", "host_failure": "restart"},
        "user_data": ud,
    }
    r = _ibm("POST", "/instances", json=body)
    if r.status_code >= 300:
        _end_lease(lease_id, "create_failed", est, 0)
        transient = r.status_code in (409, 429) or r.status_code >= 500 or any(
            w in r.text for w in ("over_quota", "capacity", "insufficient", "not_available"))
        if transient:  # quota/capacity: wait and retry, never kill the project
            raise Refused(f"IBM capacity: {r.status_code} {r.text[:200]}")
        raise RuntimeError(f"IBM create failed {r.status_code}: {r.text[:300]}")
    inst = r.json()
    db.q("UPDATE studio.gpu_leases SET instance_id=%s WHERE id=%s", inst["id"], lease_id)
    got = _ibm("GET", f"/instances/{inst['id']}").json()
    if got.get("availability", {}).get("class") != "spot":
        ibm_delete(inst["id"])
        _end_lease(lease_id, "not_spot", est, 0)
        raise RuntimeError("IBM gave a non-spot instance; deleted")
    return lease_id


def ibm_status(instance_id: str) -> dict:
    r = _ibm("GET", f"/instances/{instance_id}")
    if r.status_code == 404:
        return {"status": "deleted", "reasons": []}
    r.raise_for_status()
    d = r.json()
    return {"status": d.get("status"), "reasons": d.get("status_reasons", []), "lifecycle": d.get("lifecycle_state")}


def ibm_delete(instance_id: str) -> int:
    return _ibm("DELETE", f"/instances/{instance_id}").status_code


def ibm_list() -> list[dict]:
    out, url = [], "/instances?limit=100"
    while url:
        r = _ibm("GET", url)
        r.raise_for_status()
        d = r.json()
        out += d.get("instances", [])
        nxt = (d.get("next") or {}).get("href")
        url = nxt.split("/v1", 1)[1].split("&version=")[0].split("?version=")[0] if nxt else None
    return out


def _end_lease(lease_id: int, reason: str, reserved: float, hours: float) -> None:
    with db.tx() as c:
        lease = c.execute("SELECT * FROM studio.gpu_leases WHERE id=%s FOR UPDATE", (lease_id,)).fetchone()
        if lease["ended_at"]:
            return
        c.execute("UPDATE studio.gpu_leases SET ended_at=now(), end_reason=%s WHERE id=%s", (reason, lease_id))
        c.execute("INSERT INTO studio.spend(project_id, kind, usd, detail) VALUES (%s,'gpu_release',%s,%s)",
                  (lease["project_id"], reserved, json.dumps({"lease": lease_id})))
        c.execute("INSERT INTO studio.spend(project_id, kind, usd, detail) VALUES (%s,'gpu',%s,%s)",
                  (lease["project_id"], round(hours * float(lease["rate_usd_h"]), 4),
                   json.dumps({"lease": lease_id, "hours": round(hours, 3), "reason": reason})))


def finish_lease(lease_id: int, reason: str) -> None:
    lease = db.q1("SELECT * FROM studio.gpu_leases WHERE id=%s", lease_id)
    if lease["ended_at"]:
        return
    if lease["instance_id"]:
        code = ibm_delete(lease["instance_id"])
        if code not in (202, 204, 404):
            raise RuntimeError(f"IBM delete of {lease['instance_id']} returned {code}; lease kept open")
    reserved = float(lease["reserved_usd"]) if lease["reserved_usd"] is not None else float(
        (db.q1("SELECT usd FROM studio.spend WHERE kind='gpu_reserved' AND (detail->>'lease')::int=%s", lease_id) or {"usd": 0})["usd"])
    hours = (time.time() - lease["created_at"].timestamp()) / 3600
    _end_lease(lease_id, reason, reserved, hours)


def _boot_log(spec: dict) -> str:
    try:
        return objstore.get(spec["_boot_log_key"]).decode(errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def settle_gpu(lease_id: int, spec: dict, *, grace_s: int = 0) -> dict:
    """Shared by the workflow poll and the maintenance sweep. Never leaves a stopped VM billing.
    grace_s: how long a stopped VM must have been stopped before settling (the sweep gives the workflow
    15 minutes to do it first)."""
    lease = db.q1("SELECT * FROM studio.gpu_leases WHERE id=%s", lease_id)
    res = read_result_bytes(spec)
    if res is not None:
        observed = None
        try:
            d = json.loads(res)
            observed = d.get("observed_image")
            ok = d.get("status") == "ok"
        except ValueError:
            ok = False
        finish_lease(lease_id, "completed")
        if observed is not None and not image_matches(observed, spec["image_digest"]):
            return {"done": True, "outcome": "provider_error", "observed_image": observed,
                    "evidence": {"image_mismatch": {"sealed": spec["image_digest"], "observed": observed}}}
        return {"done": True, "outcome": "ok" if ok else "failed", "evidence": None, "observed_image": observed}
    st = ibm_status(lease["instance_id"]) if lease["instance_id"] else {"status": "deleted", "reasons": []}
    age_s = (datetime.now(timezone.utc) - lease["created_at"]).total_seconds()
    if st["status"] in ("stopped", "stopping", "deleted", "failed") and age_s > grace_s:
        res = read_result_bytes(spec)  # it may have uploaded just before powering off
        if res is not None:
            return settle_gpu(lease_id, spec)
        boot = _boot_log(spec)
        marks = [ln.strip() for ln in boot.splitlines() if any(m in ln for m in INFRA_MARKERS)]
        reasons = st.get("reasons") or []
        finish_lease(lease_id, f"no_result:{st['status']}")
        if any("preempt" in json.dumps(r).lower() for r in reasons):
            return {"done": True, "outcome": "preempted", "evidence": {"ibm_status": st}}
        if any("oom_killed" in m for m in marks):
            return {"done": True, "outcome": "oom", "evidence": {"boot_log_markers": marks[-5:]}}
        if marks:
            return {"done": True, "outcome": "provider_error", "evidence": {"boot_log_markers": marks[-5:],
                                                                          "ibm_status": st}}
        if reasons:
            return {"done": True, "outcome": "provider_error", "evidence": {"ibm_status": st}}
        # L3: no infra evidence -> it is a (failed) result, not a free re-run
        return {"done": True, "outcome": "failed", "evidence": None,
                "synthetic_result": {"status": "failed", "error": f"VM {st['status']} without a result and without infra evidence"}}
    timeout_s = int(lease["timeout_s"] or spec["timeout_s"])
    if age_s > timeout_s + 1.5 * 3600:
        finish_lease(lease_id, "timeout")
        return {"done": True, "outcome": "failed", "evidence": None,
                "synthetic_result": {"status": "failed", "error": "GPU run exceeded its sealed timeout"}}
    return {"done": False}
