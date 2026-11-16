#!/usr/bin/env python3
"""ArchLab job runner. Runs ONE harness invocation and records the result. Same file on CPU jobs
(gVisor pod on the worker) and GPU VMs (inside the pinned PyTorch image). No credentials: the job
spec carries presigned URLs for exactly one input and the outputs.

Modes
- online  (CPU pods): GET the harness through the egress proxy, PUT log + result.
- offline (GPU VMs, RUNNER_OFFLINE=1): the host already fetched /work/harness.tar.gz; the container has
  no network at all; result.json + log.txt are written to /work and the host uploads them.
In both modes run.py itself gets NO proxy variables, so the harness has no network (review M2).

JOB (env or file, JSON): harness_url, harness_sha256, harness_tree, image_digest, seed, attempt, scale,
mutation, arm, timeout_s, [eval_salt], result_put_url, log_put_url
"""
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

def no_network() -> None:
    """subprocess preexec_fn (review 2 N-M3): install a seccomp filter in the harness process so that
    socket() for anything but AF_UNIX fails with EPERM. The pod still needs the egress proxy for the
    runner's own presigned GET/PUT; the experiment code gets no network at all. x86_64 only."""
    import ctypes
    import platform
    import struct
    if platform.machine() not in ("x86_64", "AMD64"):
        raise OSError("no_network: unsupported architecture")
    def ins(code, jt, jf, k):
        return struct.pack("HBBI", code, jt, jf, k)
    LD, JEQ, RET = 0x20, 0x15, 0x06
    prog = b"".join([
        ins(LD, 0, 0, 4),                 # 0: arch
        ins(JEQ, 0, 5, 0xC000003E),       # 1: x86_64 else -> allow (unreachable on x86_64 kernels)
        ins(LD, 0, 0, 0),                 # 2: syscall nr
        ins(JEQ, 0, 3, 41),               # 3: socket() else -> allow
        ins(LD, 0, 0, 16),                # 4: args[0] (domain), low 32 bits
        ins(JEQ, 1, 0, 1),                # 5: AF_UNIX -> allow
        ins(RET, 0, 0, 0x00050000 | 1),   # 6: SECCOMP_RET_ERRNO | EPERM
        ins(RET, 0, 0, 0x7FFF0000),       # 7: SECCOMP_RET_ALLOW
    ])
    buf = ctypes.create_string_buffer(prog)
    class Fprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    fp = Fprog(len(prog) // 8, ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")
    if libc.prctl(22, 2, ctypes.byref(fp), 0, 0) != 0:  # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        raise OSError(ctypes.get_errno(), "seccomp filter failed")


PROXY_VARS = {"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"}

# Runtime determinism (CONTRACT.md, verifiability phase C). Imported by every Python process of the
# harness (it is put first on PYTHONPATH as sitecustomize), before run.py runs. Torch settings apply only
# when torch is installed. On CUDA, use_deterministic_algorithms is warn-only: an op without a
# deterministic CUDA kernel would otherwise crash a sealed GPU run that CHECK (CPU) could not foresee;
# the sealed determinism class and replication tolerance cover what remains.
DETERMINISM_PY = r'''# written by the ArchLab runner: runtime determinism for the harness (CONTRACT.md)
import json as _j, os as _o


def _archlab_determinism():
    info = {"threads": int(_o.environ.get("ARCHLAB_THREADS", "1"))}
    try:
        import importlib.util as _u
        if _u.find_spec("torch") is None:
            return info
        import torch
        torch.set_num_threads(info["threads"])
        try:
            torch.set_num_interop_threads(info["threads"])
        except RuntimeError:  # already set in this process
            pass
        cuda = torch.cuda.is_available()
        torch.use_deterministic_algorithms(True, warn_only=cuda)
        torch.backends.cudnn.deterministic = True
        torch.backends.cudnn.benchmark = False
        info.update(torch=torch.__version__, torch_cuda=torch.version.cuda, cuda_available=cuda,
                    cudnn=torch.backends.cudnn.version() if cuda else None,
                    gpu=torch.cuda.get_device_name(0) if cuda else None,
                    deterministic_algorithms="warn_only" if cuda else "strict",
                    cudnn_deterministic=True, cudnn_benchmark=False)
    except Exception as e:  # noqa: BLE001 - never break the harness; the failure is recorded
        info["error"] = f"{type(e).__name__}: {e}"[:300]
    return info


_info = _archlab_determinism()
_p = _o.environ.pop("ARCHLAB_ENV_OUT", "")  # only the first process records (children inherit the flags)
if _p:
    try:
        with open(_p, "w") as _f:
            _f.write(_j.dumps(_info))
    except OSError:
        pass
'''
THREADS = 2  # same thread count in CHECK (1-CPU pods) and RUN, so BLAS reductions split the same way


def determinism_env(seed: int, det_dir: Path, env_out: Path, threads: int = THREADS) -> dict:
    """Environment for the harness process: hash seed, thread pinning, cuBLAS workspace, determinism hook."""
    t = str(int(threads))
    return {"PYTHONHASHSEED": str(seed), "CUBLAS_WORKSPACE_CONFIG": ":4096:8",
            "OMP_NUM_THREADS": t, "MKL_NUM_THREADS": t, "OPENBLAS_NUM_THREADS": t, "NUMEXPR_NUM_THREADS": t,
            "ARCHLAB_THREADS": t, "PYTHONPATH": str(det_dir), "ARCHLAB_ENV_OUT": str(env_out)}


def host_env() -> dict:
    """Versions and hardware the result was produced on (recorded in result.json, outside the metrics)."""
    import platform
    from importlib import metadata
    out = {"python": platform.python_version(), "machine": platform.machine(), "cpu_count": os.cpu_count()}
    for pkg in ("numpy", "torch", "scipy", "scikit-learn", "pandas"):
        try:
            out[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            out[pkg] = None
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                out["cpu_model"] = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    try:
        q = subprocess.run(["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"],
                           capture_output=True, text=True, timeout=30)
        if q.returncode == 0 and q.stdout.strip():
            out["gpus"] = [x.strip() for x in q.stdout.strip().splitlines()]
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def http(method, url, data=None, ctype="application/octet-stream", tries=5):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, data=data, method=method)
            if data is not None:
                req.add_header("Content-Type", ctype)
            with urllib.request.urlopen(req, timeout=300) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            if i == tries - 1:
                raise
            print(f"[runner] {method} retry {i + 1}: {e}", file=sys.stderr)
            time.sleep(5 * (i + 1))


def main() -> int:
    job = json.loads(os.environ["JOB"] if "JOB" in os.environ else Path(sys.argv[1]).read_text())
    offline = os.environ.get("RUNNER_OFFLINE") == "1"
    work = Path(os.environ.get("RUNNER_WORK", "/work"))
    hdir, out = work / "h", work / "out"
    hdir.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    result = {"seed": job["seed"], "attempt": job.get("attempt", 1), "arm": job.get("arm", "main"),
              "mutation": job.get("mutation", "none"), "scale": job.get("scale", "full"),
              "harness_tree": job["harness_tree"], "image_digest": job["image_digest"], "status": "failed"}
    log = io.StringIO()
    try:
        blob = (work / "harness.tar.gz").read_bytes() if offline else http("GET", job["harness_url"])
        got = hashlib.sha256(blob).hexdigest()
        if got != job["harness_sha256"]:
            raise RuntimeError(f"harness sha256 mismatch: {got} != {job['harness_sha256']}")
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
            t.extractall(hdir, filter="data")
        cmd = [sys.executable, "-u", "run.py", "--seed", str(job["seed"]), "--out", str(out),
               "--scale", job.get("scale", "full"), "--mutation", job.get("mutation", "none"),
               "--arm", job.get("arm", "main")]
        print(f"[runner] {' '.join(cmd)}" + (" --eval-salt <hidden>" if job.get("eval_salt") is not None else ""), file=log)
        if job.get("eval_salt") is not None:
            cmd += ["--eval-salt", str(int(job["eval_salt"]))]
        env = {k: v for k, v in os.environ.items() if k != "JOB" and k not in PROXY_VARS}
        det_dir, env_out = work / "det", work / "harness-env.json"
        det_dir.mkdir(parents=True, exist_ok=True)
        (det_dir / "sitecustomize.py").write_text(DETERMINISM_PY)
        prior_path = env.get("PYTHONPATH")
        env.update(determinism_env(job["seed"], det_dir, env_out))
        if prior_path:
            env["PYTHONPATH"] += os.pathsep + prior_path
        print(f"[runner] determinism: PYTHONHASHSEED=seed, {THREADS} threads, CUBLAS_WORKSPACE_CONFIG=:4096:8, "
              "torch deterministic algorithms + cudnn.deterministic", file=log)
        p = subprocess.run(cmd, cwd=hdir, env=env, capture_output=True, text=True, timeout=int(job.get("timeout_s", 21600)),
                           preexec_fn=no_network)
        log.write(p.stdout[-200000:])
        log.write("\n--- stderr ---\n" + p.stderr[-200000:])
        rj = out / "result.json"
        if p.returncode != 0:
            result["error"] = f"run.py exited {p.returncode}"
        elif not rj.exists():
            result["error"] = "run.py wrote no result.json"
        else:
            h = json.loads(rj.read_text())
            if not isinstance(h.get("metrics"), dict) or not h["metrics"]:
                result["error"] = "result.json has no metrics dict"
            else:
                result["metrics"] = {k: float(v) for k, v in h["metrics"].items()
                                     if isinstance(v, (int, float)) and not isinstance(v, bool)}
                result["extra"] = {k: v for k, v in h.items() if k != "metrics"}
                result["status"] = "ok"
    except subprocess.TimeoutExpired:
        result["error"] = "timeout"
    except Exception as e:  # noqa: BLE001
        result["error"] = f"{type(e).__name__}: {e}"
    try:  # outside metrics: never part of the canonical metrics hash (sealkit.determinism)
        result["env"] = host_env()
        hp = work / "harness-env.json"
        if hp.exists():
            result["env"]["harness"] = json.loads(hp.read_text())
    except Exception as e:  # noqa: BLE001
        result["env"] = {"error": f"{type(e).__name__}: {e}"[:300]}
    result["runtime_s"] = round(time.time() - t0, 1)
    print(json.dumps({k: result[k] for k in ("seed", "status", "runtime_s")}))
    log_bytes, res_bytes = log.getvalue().encode(errors="replace"), json.dumps(result).encode()
    if offline:
        (work / "log.txt").write_bytes(log_bytes)
        (work / "result.json").write_bytes(res_bytes)
    else:
        http("PUT", job["log_put_url"], log_bytes, "text/plain")
        http("PUT", job["result_put_url"], res_bytes, "application/json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
