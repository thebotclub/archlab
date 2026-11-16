"""Monthly restore drill (architecture review 2026-11-11 M10). Runs as CronJob `archlab-drill` under its
own ServiceAccount (create/delete ONE CNPG cluster name, read ONE secret, write ONE ConfigMap).

1. create CNPG cluster `archlab-db-drill` that RECOVERS from the barman backups in the backup bucket
2. wait until it is healthy, connect with its superuser secret, check the restored data is recent
3. delete the drill cluster; write the outcome to ConfigMap `archlab-drill-result`
The core's health check alerts if the last success is older than 35 days or the last run failed."""
import base64
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from .config import S

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
API = "https://kubernetes.default.svc"
NAME = "archlab-db-drill"
CM = "archlab-drill-result"


def _c() -> httpx.Client:
    return httpx.Client(base_url=API, verify=str(SA / "ca.crt"), timeout=60,
                        headers={"Authorization": f"Bearer {(SA / 'token').read_text()}"})


def cluster_manifest() -> dict:
    bucket = S.require("backup_bucket")
    image = os.environ["ARCHLAB_PG_IMAGE"]
    return {
        "apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
        "metadata": {"name": NAME, "namespace": S.namespace, "labels": {"archlab.thebot.club/drill": "true"}},
        "spec": {
            "instances": 1, "imageName": image, "enableSuperuserAccess": True,
            "storage": {"size": "20Gi", "storageClass": "local-path"},
            "resources": {"requests": {"cpu": "100m", "memory": "512Mi"}, "limits": {"memory": "1Gi"}},
            "env": [{"name": "AWS_REQUEST_CHECKSUM_CALCULATION", "value": "when_required"},
                    {"name": "AWS_RESPONSE_CHECKSUM_VALIDATION", "value": "when_required"}],
            "bootstrap": {"recovery": {"source": "archlab-db-backup"}},
            "externalClusters": [{"name": "archlab-db-backup", "barmanObjectStore": {
                "destinationPath": f"s3://{bucket}/cnpg", "serverName": "archlab-db",
                "endpointURL": "https://storage.googleapis.com",
                "s3Credentials": {"accessKeyId": {"name": "archlab-db-backup-s3", "key": "ACCESS_KEY_ID"},
                                  "secretAccessKey": {"name": "archlab-db-backup-s3", "key": "ACCESS_SECRET_KEY"},
                                  "region": {"name": "archlab-db-backup-s3", "key": "REGION"}},
                "wal": {"maxParallel": 4}}}],
            "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
                {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In",
                                       "values": S.core_nodes()}]}]}}},
        },
    }


def _write_result(c: httpx.Client, status: str, detail: str) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    path = f"/api/v1/namespaces/{S.namespace}/configmaps/{CM}"
    cur = c.get(path)
    data = (cur.json().get("data") or {}) if cur.status_code == 200 else {}
    data.update({"last_run": now, "last_status": status, "detail": detail[:2000]})
    if status == "ok":
        data["last_success"] = now
    body = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": CM, "namespace": S.namespace}, "data": data}
    if cur.status_code == 200:
        c.put(path, json=body).raise_for_status()
    else:
        c.post(f"/api/v1/namespaces/{S.namespace}/configmaps", json=body).raise_for_status()


def run() -> None:
    import psycopg
    cl = f"/apis/postgresql.cnpg.io/v1/namespaces/{S.namespace}/clusters"
    with _c() as c:
        try:
            if c.get(f"{cl}/{NAME}").status_code == 200:  # leftover from a crashed drill
                c.delete(f"{cl}/{NAME}")
                time.sleep(60)
            c.post(cl, json=cluster_manifest()).raise_for_status()
            deadline = time.time() + 3600
            while time.time() < deadline:
                st = c.get(f"{cl}/{NAME}").json().get("status", {})
                if st.get("readyInstances") == 1 and "healthy" in (st.get("phase") or "").lower():
                    break
                time.sleep(20)
            else:
                raise RuntimeError(f"drill cluster not healthy after 60 min: {st.get('phase')}")
            sec = c.get(f"/api/v1/namespaces/{S.namespace}/secrets/{NAME}-superuser").raise_for_status().json()["data"]
            user, pw = (base64.b64decode(sec[k]).decode() for k in ("username", "password"))
            con = None
            for _ in range(40):  # healthy status can precede the -rw service accepting connections
                try:
                    con = psycopg.connect(host=f"{NAME}-rw.{S.namespace}.svc", port=5432, dbname="archlab", user=user,
                                          password=pw, connect_timeout=30)
                    break
                except psycopg.OperationalError:
                    time.sleep(15)
            if con is None:
                raise RuntimeError("drill cluster never accepted connections")
            with con:
                n_proj = con.execute("SELECT count(*) FROM studio.projects").fetchone()[0]
                n_seal = con.execute("SELECT count(*) FROM studio.seals").fetchone()[0]
                last = con.execute("SELECT max(at) FROM studio.events").fetchone()[0]
            age_h = (datetime.now(timezone.utc) - last).total_seconds() / 3600 if last else 1e9
            detail = json.dumps({"projects": n_proj, "seals": n_seal, "last_event": str(last), "staleness_h": round(age_h, 1)})
            if n_proj == 0 or age_h > 30:
                raise RuntimeError(f"restored data looks wrong or stale: {detail}")
            _write_result(c, "ok", detail)
            print("drill ok", detail)
        except Exception as e:  # noqa: BLE001
            _write_result(c, "failed", f"{type(e).__name__}: {e}")
            print("drill FAILED", e)
            raise
        finally:
            c.delete(f"{cl}/{NAME}")
