"""Minimal in-cluster Kubernetes client: create/watch/delete sandboxed Jobs on the archlab worker.
The core's ServiceAccount may only manage Jobs/Pods in its own namespace (deploy/app/rbac.yaml)."""
import time
from pathlib import Path

import httpx

from .config import S

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
API = "https://kubernetes.default.svc"
# review M2/M3: worker jobs have no direct internet; they reach allowlisted hosts through the archlab
# egress proxy (runs: GCS only; builds: GCS + the LiteLLM gateway).
_PROXY = f"http://archlab-egress.{S.namespace}.svc.cluster.local"
PROXY_ENV_RUN = {"HTTPS_PROXY": f"{_PROXY}:3128", "https_proxy": f"{_PROXY}:3128", "NO_PROXY": "", "no_proxy": ""}
PROXY_ENV_BUILD = {"HTTPS_PROXY": f"{_PROXY}:3129", "https_proxy": f"{_PROXY}:3129", "NO_PROXY": "", "no_proxy": ""}


def _c() -> httpx.Client:
    return httpx.Client(base_url=API, verify=str(SA / "ca.crt"), timeout=30,
                        headers={"Authorization": f"Bearer {(SA / 'token').read_text()}"})


def worker_job(name: str, *, image: str, command: list[str], env: dict[str, str] | None = None,
               secret_env: dict[str, tuple[str, str]] | None = None, cpu: str = "2", memory: str = "6Gi",
               deadline_s: int = 6 * 3600, labels: dict | None = None) -> dict:
    """A Job that the admission policy will accept on the worker: gVisor, no SA token, no secret volumes,
    non-root, read-only root fs except /work + /tmp (emptyDir)."""
    envs = [{"name": k, "value": v} for k, v in (env or {}).items()]
    envs += [{"name": k, "valueFrom": {"secretKeyRef": {"name": s, "key": key}}}
             for k, (s, key) in (secret_env or {}).items()]
    lab = {"app.kubernetes.io/part-of": "archlab-studio", "archlab.thebot.club/netpol": "explicit",
           "archlab.thebot.club/role": "worker-job", **(labels or {})}
    return {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": name, "namespace": S.namespace, "labels": lab},
        "spec": {
            "backoffLimit": 0, "activeDeadlineSeconds": deadline_s, "ttlSecondsAfterFinished": 3 * 86400,
            "template": {
                "metadata": {"labels": lab},
                "spec": {
                    "runtimeClassName": "gvisor", "restartPolicy": "Never",
                    "automountServiceAccountToken": False, "enableServiceLinks": False,
                    "priorityClassName": "fleet-batch-research",
                    "imagePullSecrets": [{"name": "archlab-registry"}],
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                                        "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "job", "image": image, "imagePullPolicy": "IfNotPresent",
                        "command": command, "env": envs, "workingDir": "/work",
                        "resources": {"requests": {"cpu": cpu, "memory": memory}, "limits": {"memory": memory}},
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                            "capabilities": {"drop": ["ALL"]}},
                        "volumeMounts": [{"name": "work", "mountPath": "/work"}, {"name": "tmp", "mountPath": "/tmp"}],
                    }],
                    "volumes": [{"name": "work", "emptyDir": {"sizeLimit": "20Gi"}},
                                {"name": "tmp", "emptyDir": {"sizeLimit": "5Gi"}}],
                },
            },
        },
    }


IDENTITY_LABELS = ("archlab.thebot.club/project", "archlab.thebot.club/tag", "archlab.thebot.club/seed",
                   "archlab.thebot.club/attempt", "archlab.thebot.club/kind")


def create_job(manifest: dict) -> None:
    """Idempotent on replay, but a 409 for a DIFFERENT job (name collision) is an error (review L4)."""
    name = manifest["metadata"]["name"]
    with _c() as c:
        r = c.post(f"/apis/batch/v1/namespaces/{S.namespace}/jobs", json=manifest)
        if r.status_code == 409:
            ex = c.get(f"/apis/batch/v1/namespaces/{S.namespace}/jobs/{name}").raise_for_status().json()
            have, want = ex["metadata"].get("labels", {}), manifest["metadata"]["labels"]
            diff = [k for k in IDENTITY_LABELS if have.get(k) != want.get(k)]
            if diff:
                raise RuntimeError(f"job name collision on {name}: existing job differs in {diff}")
            return
        r.raise_for_status()


def job_status(name: str) -> dict:
    """{"state": running|succeeded|failed|missing, "reason": str|None}"""
    with _c() as c:
        r = c.get(f"/apis/batch/v1/namespaces/{S.namespace}/jobs/{name}")
        if r.status_code == 404:
            return {"state": "missing", "reason": None}
        r.raise_for_status()
        st = r.json().get("status", {})
        if st.get("succeeded"):
            return {"state": "succeeded", "reason": None}
        for cond in st.get("conditions") or []:
            if cond.get("type") == "Failed" and cond.get("status") == "True":
                return {"state": "failed", "reason": cond.get("reason")}
        return {"state": "running", "reason": None}


def job_state(name: str) -> str:
    return job_status(name)["state"]


def _pods(c: httpx.Client, name: str) -> list[dict]:
    return c.get(f"/api/v1/namespaces/{S.namespace}/pods", params={"labelSelector": f"job-name={name}"}).json().get("items", [])


def job_image_id(name: str) -> str | None:
    """The image the job's container actually ran (kubelet-reported imageID), for the H2 check."""
    with _c() as c:
        for pod in reversed(_pods(c, name)):
            for cs in pod.get("status", {}).get("containerStatuses") or []:
                if cs.get("imageID"):
                    return cs["imageID"]
    return None


def job_pod_failure(name: str) -> dict:
    with _c() as c:
        pods = _pods(c, name)
    if not pods:
        return {"node_lost": True, "detail": "no pod"}
    st = pods[-1].get("status", {})
    out = {"phase": st.get("phase"), "reason": st.get("reason")}
    if st.get("reason") in ("Evicted", "NodeLost", "Shutdown", "Terminated", "UnexpectedAdmissionError"):
        out["evicted"] = True
    for cs in st.get("containerStatuses") or []:
        term = (cs.get("state") or {}).get("terminated") or (cs.get("lastState") or {}).get("terminated") or {}
        if term.get("reason") == "OOMKilled":
            out["oom"] = True
        out["exit_code"] = term.get("exitCode")
    return out


def job_logs(name: str, tail: int = 200) -> str:
    with _c() as c:
        items = _pods(c, name)
        if not items:
            return ""
        pod = items[-1]["metadata"]["name"]
        r = c.get(f"/api/v1/namespaces/{S.namespace}/pods/{pod}/log", params={"tailLines": tail})
        return r.text if r.status_code == 200 else ""


def delete_job(name: str) -> None:
    with _c() as c:
        c.delete(f"/apis/batch/v1/namespaces/{S.namespace}/jobs/{name}", params={"propagationPolicy": "Background"})


def list_jobs(label_selector: str) -> list[dict]:
    with _c() as c:
        return c.get(f"/apis/batch/v1/namespaces/{S.namespace}/jobs",
                     params={"labelSelector": label_selector}).raise_for_status().json().get("items", [])


def get(path: str) -> dict | None:
    with _c() as c:
        r = c.get(path)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()


def wait_job(name: str, timeout_s: int, poll_s: int = 15) -> str:
    end = time.time() + timeout_s
    while time.time() < end:
        st = job_state(name)
        if st in ("succeeded", "failed", "missing"):
            return st
        time.sleep(poll_s)
    return "timeout"
