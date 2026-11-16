"""Object storage (GCS via its S3 API, HMAC of the bucket-scoped SA). System of record for artefacts.
Jobs never get credentials: they get short-lived presigned URLs for exactly the objects they need."""
import hashlib
import mimetypes

import boto3
from botocore.config import Config

from . import db
from .config import S, secret

_client = None


def _bucket() -> str:
    """The deployment's bucket (ARCHLAB_BUCKET); a clear error when it is not set."""
    return S.require("bucket")


def client():
    global _client
    if _client is None:
        _client = boto3.client(
            "s3", endpoint_url=S.s3_endpoint, region_name="auto",
            aws_access_key_id=secret("ARCHLAB_S3_ACCESS_KEY_ID"),
            aws_secret_access_key=secret("ARCHLAB_S3_SECRET"),
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                          request_checksum_calculation="when_required",
                          response_checksum_validation="when_required"),
        )
    return _client


def put(key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
    b = _bucket()
    client().put_object(Bucket=b, Key=key, Body=data, ContentType=content_type)
    return f"s3://{b}/{key}"


def get(key: str) -> bytes:
    b = _bucket()
    return client().get_object(Bucket=b, Key=key)["Body"].read()


def exists(key: str) -> bool:
    b = _bucket()
    try:
        client().head_object(Bucket=b, Key=key)
        return True
    except client().exceptions.ClientError:
        return False


def list_keys(prefix: str) -> list[str]:
    out, token = [], None
    while True:
        kw = {"Bucket": _bucket(), "Prefix": prefix}
        if token:
            kw["ContinuationToken"] = token
        r = client().list_objects_v2(**kw)
        out += [o["Key"] for o in r.get("Contents", [])]
        if not r.get("IsTruncated"):
            return out
        token = r["NextContinuationToken"]


def presign_get(key: str, seconds: int = 6 * 3600) -> str:
    b = _bucket()
    return client().generate_presigned_url("get_object", Params={"Bucket": b, "Key": key}, ExpiresIn=seconds)


def presign_put(key: str, seconds: int = 24 * 3600, content_type: str = "application/octet-stream") -> str:
    b = _bucket()
    return client().generate_presigned_url(
        "put_object", Params={"Bucket": b, "Key": key, "ContentType": content_type}, ExpiresIn=seconds)


def save_artefact(project_id: str, name: str, data: bytes, content_type: str | None = None) -> dict:
    """Content-addressed, immutable: the DB row (append-only) pins name -> sha256."""
    sha = hashlib.sha256(data).hexdigest()
    ct = content_type or mimetypes.guess_type(name)[0] or "application/octet-stream"
    key = f"projects/{project_id}/artefacts/{sha[:16]}-{name.replace('/', '__')}"
    existing = db.q1("SELECT sha256 FROM studio.artefacts WHERE project_id=%s AND name=%s", project_id, name)
    if existing:
        if existing["sha256"] != sha:
            raise RuntimeError(f"artefact {name} already recorded with a different hash (immutable)")
        return {"name": name, "sha256": sha, "key": key}
    # content-addressed key: if a crashed earlier attempt already uploaded it, don't overwrite (the app's
    # storage identity has no delete/overwrite permission - review M10)
    uri = f"s3://{_bucket()}/{key}" if exists(key) else put(key, data, ct)
    db.q("INSERT INTO studio.artefacts(project_id,name,sha256,uri,bytes,content_type) VALUES (%s,%s,%s,%s,%s,%s)",
         project_id, name, sha, uri, len(data), ct)
    return {"name": name, "sha256": sha, "key": key}


def load_artefact(project_id: str, name: str) -> bytes | None:
    r = db.q1("SELECT uri, sha256 FROM studio.artefacts WHERE project_id=%s AND name=%s", project_id, name)
    if not r:
        return None
    data = get(r["uri"].split("/", 3)[3])
    if hashlib.sha256(data).hexdigest() != r["sha256"]:
        raise RuntimeError(f"artefact {name} failed its hash check")
    return data
