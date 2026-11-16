"""Runtime settings. Secrets come from files (FOO_FILE) or env; nothing secret is ever logged."""
import os
from dataclasses import dataclass, field
from pathlib import Path


def secret(name: str, default: str | None = None) -> str:
    path = os.environ.get(f"{name}_FILE")
    if path and Path(path).exists():
        return Path(path).read_text().strip()
    val = os.environ.get(name, default)
    if val is None:
        raise RuntimeError(f"{name} (or {name}_FILE) is not configured")
    return val


def env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    namespace: str = field(default_factory=lambda: env("ARCHLAB_NAMESPACE", "archlab-studio"))
    public_url: str = field(default_factory=lambda: env("ARCHLAB_PUBLIC_URL", "https://app.archlab.app"))
    site_url: str = field(default_factory=lambda: env("ARCHLAB_SITE_URL", "https://archlab.app"))
    # object-store bucket (deployment-only; read with S.require("bucket"))
    bucket: str = field(default_factory=lambda: env("ARCHLAB_BUCKET", ""))
    # restore drill: the bucket holding the CNPG barman backups (deployment-only)
    backup_bucket: str = field(default_factory=lambda: env("ARCHLAB_BACKUP_BUCKET", ""))
    # proxy addresses whose X-Forwarded-* headers uvicorn trusts (the cluster's pod CIDR, from the deployment).
    # Empty => uvicorn's own default (local proxies only).
    forwarded_allow_ips: str = field(default_factory=lambda: env("ARCHLAB_FORWARDED_ALLOW_IPS", "").strip())
    s3_endpoint: str = field(default_factory=lambda: env("ARCHLAB_S3_ENDPOINT", "https://storage.googleapis.com"))
    litellm_base: str = field(default_factory=lambda: env("ARCHLAB_LITELLM_BASE", "https://models.thebot.club"))
    # the core's own model calls: in-cluster LiteLLM (no Cloudflare 100 s idle limit). litellm_base stays
    # the public URL handed to builder jobs, which reach it only through the egress proxy.
    litellm_api_base: str = field(default_factory=lambda: env("ARCHLAB_LITELLM_API_BASE", "")
                                  or env("ARCHLAB_LITELLM_BASE", "https://models.thebot.club"))
    ledger_repo: str = field(default_factory=lambda: env("ARCHLAB_LEDGER_REPO", "thebotclub/archlab-ledger"))
    ledger_branch: str = field(default_factory=lambda: env("ARCHLAB_LEDGER_BRANCH", "master"))
    runtime_image: str = field(default_factory=lambda: env("ARCHLAB_RUNTIME_IMAGE", ""))
    # public slim run image (runtime/Dockerfile.run, name@sha256:...); empty = CPU runs use runtime_image
    run_image: str = field(default_factory=lambda: env("ARCHLAB_RUN_IMAGE", ""))
    # long-lived operator Rekor key (sealkit.rekor): PATH of the private PEM mounted from a k8s Secret
    operator_key_file: str = field(default_factory=lambda: env("ARCHLAB_OPERATOR_KEY_FILE", ""))
    gpu_image: str = field(default_factory=lambda: env(
        "ARCHLAB_GPU_IMAGE",
        "docker.io/pytorch/pytorch:2.14.1-cuda12.6-cudnn9-runtime@sha256:"
        "1262abc856a428933c0477b4be87079173a0b087b7691c47fcb396b7b5775c56"))
    # models (litellm aliases, all on the archlab-studio key)
    model_top: str = field(default_factory=lambda: env("ARCHLAB_MODEL_TOP", "anthropic/claude-opus-5-5"))
    model_mid: str = field(default_factory=lambda: env("ARCHLAB_MODEL_MID", "anthropic/claude-sonnet-5-5"))
    model_builder: str = field(default_factory=lambda: env("ARCHLAB_MODEL_BUILDER", "anthropic/claude-opus-5-5"))
    model_builder_small: str = field(default_factory=lambda: env("ARCHLAB_MODEL_BUILDER_SMALL", "anthropic/claude-haiku-4-5-20251001"))
    model_attack_a: str = field(default_factory=lambda: env("ARCHLAB_MODEL_ATTACK_A", "anthropic/claude-sonnet-5-5"))
    model_attack_b: str = field(default_factory=lambda: env("ARCHLAB_MODEL_ATTACK_B", "codex/gpt-6.1-sol"))
    # monthly envelopes (owner decision 2026-11-10: $2,200 GPU + $800 model calls)
    month_gpu_cap_usd: float = field(default_factory=lambda: float(env("ARCHLAB_MONTH_GPU_CAP", "2200")))
    month_llm_cap_usd: float = field(default_factory=lambda: float(env("ARCHLAB_MONTH_LLM_CAP", "800")))
    # IBM GPU pool. The VPC / subnet / image / resource-group IDs identify private infrastructure: they come only
    # from the deployment (deploy/app/core.yaml), never from the repo. Read them with S.require(...) where used.
    ibm_region: str = field(default_factory=lambda: env("ARCHLAB_IBM_REGION", "eu-de"))
    ibm_zone: str = field(default_factory=lambda: env("ARCHLAB_IBM_ZONE", "eu-de-1"))
    ibm_vpc: str = field(default_factory=lambda: env("ARCHLAB_IBM_VPC", ""))
    ibm_subnet: str = field(default_factory=lambda: env("ARCHLAB_IBM_SUBNET", ""))
    ibm_image: str = field(default_factory=lambda: env("ARCHLAB_IBM_IMAGE", ""))
    ibm_resource_group: str = field(default_factory=lambda: env("ARCHLAB_IBM_RESOURCE_GROUP", ""))
    ibm_profile: str = field(default_factory=lambda: env("ARCHLAB_IBM_PROFILE", "gx3-24x120x1l40s"))
    ibm_rate_usd_h: float = field(default_factory=lambda: float(env("ARCHLAB_IBM_RATE", "1.10")))
    ibm_max_concurrent: int = field(default_factory=lambda: int(env("ARCHLAB_IBM_MAX_CONCURRENT", "4")))
    worker_selector: str = "fabric.thebot.club/tier=archlab"
    # H8 alerts: Telegram DM to the lab owner (chat id from the deployment; required only when an alert is sent)
    alert_chat_id: str = field(default_factory=lambda: env("ARCHLAB_ALERT_CHAT_ID", ""))
    # contact address sent to public literature APIs (OpenAlex polite pool); generic unless the deployment sets one
    contact_email: str = field(default_factory=lambda: env("ARCHLAB_CONTACT_EMAIL", "").strip()
                               or "archlab-studio@users.noreply.github.com")
    # k8s node hostnames that may run core workloads (comma-separated; the restore drill pins its DB to them)
    core_nodes_csv: str = field(default_factory=lambda: env("ARCHLAB_CORE_NODES", ""))
    # M12 reconciliation: alert when recorded spend and the provider's figure drift apart by more than this
    reconcile_tolerance: float = field(default_factory=lambda: float(env("ARCHLAB_RECONCILE_TOLERANCE", "0.10")))
    session_days: int = 14
    # design loop: model spend (designer + plan reviewer + advisor) after which the loop stops redesigning
    # on its own and opens the gate
    design_loop_llm_usd: float = field(default_factory=lambda: float(env("ARCHLAB_DESIGN_LOOP_LLM_USD", "20")))
    # owner decision 2026-11-16: auto-approve of $0 CPU designs exists but is OFF unless explicitly enabled
    auto_approve_cpu: bool = field(default_factory=lambda: env("ARCHLAB_AUTO_APPROVE_CPU", "").strip().lower()
                                   in ("1", "true", "yes", "on"))
    # Cloudflare Access SSO (studio.access). Either empty => the feature is off and login is password + TOTP.
    # The team domain (e.g. "<team>.cloudflareaccess.com") comes from the deployment, never from the repo.
    cf_access_team_domain: str = field(default_factory=lambda: env("ARCHLAB_CF_ACCESS_TEAM_DOMAIN", "").strip()
                                       .removeprefix("https://").rstrip("/"))
    cf_access_aud: str = field(default_factory=lambda: env("ARCHLAB_CF_ACCESS_AUD", "").strip())

    def require(self, attr: str) -> str:
        """A deployment-only setting, or a clear error naming its env var when unset. Called where a feature
        actually needs the value, so importing the config (or using an unrelated feature) never fails."""
        val = getattr(self, attr)
        if not str(val).strip():
            raise RuntimeError(f"{REQUIRED_ENV.get(attr, attr)} is not set; {attr} has no default in the repo "
                               "(set it in the deployment, e.g. deploy/app/core.yaml)")
        return val

    def core_nodes(self) -> list[str]:
        """ARCHLAB_CORE_NODES as a list; a clear error when the deployment does not set it."""
        nodes = [n.strip() for n in self.require("core_nodes_csv").split(",") if n.strip()]
        if not nodes:
            raise RuntimeError("ARCHLAB_CORE_NODES lists no nodes")
        return nodes


# settings with no default in the repo (private infrastructure identifiers) -> the env var that provides each
REQUIRED_ENV = {
    "bucket": "ARCHLAB_BUCKET",
    "backup_bucket": "ARCHLAB_BACKUP_BUCKET",
    "ibm_vpc": "ARCHLAB_IBM_VPC",
    "ibm_subnet": "ARCHLAB_IBM_SUBNET",
    "ibm_image": "ARCHLAB_IBM_IMAGE",
    "ibm_resource_group": "ARCHLAB_IBM_RESOURCE_GROUP",
    "alert_chat_id": "ARCHLAB_ALERT_CHAT_ID",
    "core_nodes_csv": "ARCHLAB_CORE_NODES",
}

S = Settings()
