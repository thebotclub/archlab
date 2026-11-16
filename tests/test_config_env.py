"""Private infrastructure IDs have no repo default: config must import and work without them, and fail with a
clear message naming the env var only where a feature actually needs one (open-source hygiene, phase A)."""
import pytest

from studio import compute
from studio import config as cfg

# env vars with no repo default -> the manifest(s) under deploy/app that must set them
INFRA_ENV = ("ARCHLAB_IBM_VPC", "ARCHLAB_IBM_SUBNET", "ARCHLAB_IBM_IMAGE", "ARCHLAB_IBM_RESOURCE_GROUP",
             "ARCHLAB_ALERT_CHAT_ID", "ARCHLAB_CORE_NODES", "ARCHLAB_BUCKET", "ARCHLAB_BACKUP_BUCKET")
CORE_ENV = ("ARCHLAB_IBM_VPC", "ARCHLAB_IBM_SUBNET", "ARCHLAB_IBM_IMAGE", "ARCHLAB_IBM_RESOURCE_GROUP",
            "ARCHLAB_ALERT_CHAT_ID", "ARCHLAB_CORE_NODES", "ARCHLAB_BUCKET", "ARCHLAB_CONTACT_EMAIL",
            "ARCHLAB_FORWARDED_ALLOW_IPS")
DRILL_ENV = ("ARCHLAB_CORE_NODES", "ARCHLAB_BACKUP_BUCKET", "ARCHLAB_PG_IMAGE")


@pytest.fixture
def bare(monkeypatch):
    for k in INFRA_ENV + ("ARCHLAB_CONTACT_EMAIL", "ARCHLAB_FORWARDED_ALLOW_IPS"):
        monkeypatch.delenv(k, raising=False)
    return cfg.Settings()


def test_settings_construct_without_infra_env(bare):
    assert bare.ibm_vpc == bare.ibm_subnet == bare.ibm_image == bare.ibm_resource_group == bare.alert_chat_id == ""
    assert bare.bucket == bare.backup_bucket == bare.forwarded_allow_ips == ""
    assert bare.ibm_region and bare.namespace  # unrelated settings unaffected


@pytest.mark.parametrize("attr", sorted(cfg.REQUIRED_ENV))
def test_require_names_the_missing_env_var(bare, attr):
    with pytest.raises(RuntimeError, match=cfg.REQUIRED_ENV[attr]):
        bare.require(attr)


def test_require_returns_value_from_env(monkeypatch):
    monkeypatch.setenv("ARCHLAB_IBM_VPC", "vpc-from-env")
    monkeypatch.setenv("ARCHLAB_ALERT_CHAT_ID", "42")
    s = cfg.Settings()
    assert s.require("ibm_vpc") == "vpc-from-env" and s.require("alert_chat_id") == "42"


def test_required_env_covers_every_blank_infra_default(bare):
    assert set(cfg.REQUIRED_ENV.values()) == set(INFRA_ENV)


def test_ibm_dispatch_fails_before_reserving_money(bare, monkeypatch):
    monkeypatch.setattr(compute, "S", bare)
    monkeypatch.setattr(compute, "find_open_lease", lambda *a: None)
    reserved = []
    monkeypatch.setattr(compute, "_reserve_and_record", lambda *a: reserved.append(a) or (1, 0.0))
    with pytest.raises(RuntimeError, match="ARCHLAB_IBM_VPC"):
        compute.dispatch_ibm("p1", "n", {"timeout_s": 60, "image_digest": "x"}, seed=1, attempt=1)
    assert reserved == []


def test_contact_email_default_is_generic(bare, monkeypatch):
    assert bare.contact_email.endswith("@users.noreply.github.com")
    monkeypatch.setenv("ARCHLAB_CONTACT_EMAIL", "ops@example.org")
    assert cfg.Settings().contact_email == "ops@example.org"


def test_openalex_user_agent_uses_configured_contact(monkeypatch):
    from studio import roles
    seen = {}

    class R:
        def raise_for_status(self):
            pass

        def json(self):
            return {"results": []}

    def fake_get(url, **kw):
        seen.update(kw["headers"])
        return R()

    monkeypatch.setattr(roles, "S", cfg.Settings(contact_email="ops@example.org"))
    monkeypatch.setattr(roles.httpx, "get", fake_get)
    roles.openalex_search(["x"])
    assert seen["User-Agent"].endswith("(mailto:ops@example.org)")


def test_core_nodes_parse_and_missing(bare, monkeypatch):
    with pytest.raises(RuntimeError, match="ARCHLAB_CORE_NODES"):
        bare.core_nodes()
    monkeypatch.setenv("ARCHLAB_CORE_NODES", " node-a, node-b ,,")
    assert cfg.Settings().core_nodes() == ["node-a", "node-b"]
    monkeypatch.setenv("ARCHLAB_CORE_NODES", " , ")
    with pytest.raises(RuntimeError, match="no nodes"):
        cfg.Settings().core_nodes()


def test_drill_pins_db_to_configured_nodes(monkeypatch):
    from studio import drill
    monkeypatch.setenv("ARCHLAB_PG_IMAGE", "pg@sha256:0")
    monkeypatch.setattr(drill, "S", cfg.Settings(core_nodes_csv="node-a,node-b",
                                                     backup_bucket="bk-test"))
    terms = drill.cluster_manifest()["spec"]["affinity"]["nodeAffinity"][
        "requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
    assert terms[0]["matchExpressions"][0]["values"] == ["node-a", "node-b"]
    src = drill.cluster_manifest()["spec"]["externalClusters"][0]["barmanObjectStore"]["destinationPath"]
    assert src == "s3:" + "//bk-test/cnpg"


def test_drill_needs_backup_bucket(bare, monkeypatch):
    from studio import drill
    monkeypatch.setenv("ARCHLAB_PG_IMAGE", "pg@sha256:0")
    monkeypatch.setattr(drill, "S", bare)
    with pytest.raises(RuntimeError, match="ARCHLAB_BACKUP_BUCKET"):
        drill.cluster_manifest()


def test_objstore_needs_bucket_before_any_call(bare, monkeypatch):
    from studio import objstore
    monkeypatch.setattr(objstore, "S", bare)
    monkeypatch.setattr(objstore, "client", lambda: (_ for _ in ()).throw(AssertionError("client used")))
    with pytest.raises(RuntimeError, match="ARCHLAB_BUCKET"):
        objstore.presign_get("k")
    monkeypatch.setattr(objstore, "S", cfg.Settings(bucket="b-test"))
    assert objstore._bucket() == "b-test"


def test_forwarded_allow_ips_from_env(bare, monkeypatch):
    monkeypatch.setenv("ARCHLAB_FORWARDED_ALLOW_IPS", " 192.0.2.0/24 ")
    assert cfg.Settings().forwarded_allow_ips == "192.0.2.0/24"


def test_deployment_manifest_sets_every_required_env():
    """Production keeps the former defaults: the deploy/ manifests (private ops repo) must set them all."""
    from pathlib import Path
    app = Path(__file__).resolve().parent.parent / "deploy" / "app"
    if not app.exists():
        pytest.skip("deploy/ lives in the private ops repo")
    core, drill = (app / "core.yaml").read_text(), (app / "drill.yaml").read_text()
    for k in CORE_ENV:
        assert f"name: {k}, value:" in core, k
    for k in DRILL_ENV:
        assert f"name: {k}, value:" in drill, k
