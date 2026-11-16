"""Push files to the public ledger as ONE fast-forward commit via the GitHub Git Data API.
Only this module (in the core pod) holds the ledger credential: a GitHub App key that mints 1-hour
installation tokens. The ledger ruleset forbids force-push/deletion, so history can only grow.

Paths are immutable: pushing a path that already exists with DIFFERENT bytes raises FileExistsError.
Pushing bytes identical to what is already there is a no-op that returns the commit that added them
(review M8: a crashed-and-retried seal step must converge, not wedge)."""
import base64
import hashlib
import time

import httpx
import jwt

from .config import S, secret

API = "https://api.github.com"


def _app_token() -> str:
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": secret("ARCHLAB_GH_APP_ID")},
                         secret("ARCHLAB_GH_APP_KEY"), algorithm="RS256")
    inst = secret("ARCHLAB_GH_INSTALLATION_ID")
    r = httpx.post(f"{API}/app/installations/{inst}/access_tokens",
                   headers={"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"},
                   json={"repositories": [S.ledger_repo.split("/")[1]], "permissions": {"contents": "write"}},
                   timeout=30)
    r.raise_for_status()
    return r.json()["token"]


def _git_blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def _client() -> httpx.Client:
    return httpx.Client(headers={"Authorization": f"Bearer {_app_token()}", "Accept": "application/vnd.github+json"},
                        timeout=60)


def read_file(path: str) -> bytes | None:
    """Public read of a ledger file at the branch head (no credential needed)."""
    r = httpx.get(f"https://raw.githubusercontent.com/{S.ledger_repo}/{S.ledger_branch}/{path}", timeout=30)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.content


def commit_files(files: dict[str, bytes], message: str) -> str:
    """files: repo path -> bytes. Returns the commit sha that contains exactly these bytes."""
    repo = f"{API}/repos/{S.ledger_repo}"
    with _client() as c:
        for attempt in range(3):
            ref = c.get(f"{repo}/git/ref/heads/{S.ledger_branch}").raise_for_status().json()
            head = ref["object"]["sha"]
            base_tree = c.get(f"{repo}/git/commits/{head}").raise_for_status().json()["tree"]["sha"]
            todo, identical = {}, []
            for path, data in files.items():
                r = c.get(f"{repo}/contents/{path}", params={"ref": head})
                if r.status_code == 200:
                    if r.json().get("sha") != _git_blob_sha(data):
                        raise FileExistsError(f"ledger already has {path} with different content: ledger files are immutable")
                    identical.append(path)
                else:
                    todo[path] = data
            if not todo:  # everything already there, byte-identical: return the commit that added it
                r = c.get(f"{repo}/commits", params={"path": identical[0], "sha": head, "per_page": 1}).raise_for_status()
                return r.json()[0]["sha"]
            tree = []
            for path, data in todo.items():
                blob = c.post(f"{repo}/git/blobs", json={"content": base64.b64encode(data).decode(),
                                                         "encoding": "base64"}).raise_for_status().json()
                tree.append({"path": path, "mode": "100644", "type": "blob", "sha": blob["sha"]})
            new_tree = c.post(f"{repo}/git/trees", json={"base_tree": base_tree, "tree": tree}).raise_for_status().json()
            commit = c.post(f"{repo}/git/commits", json={"message": message, "tree": new_tree["sha"],
                                                         "parents": [head]}).raise_for_status().json()
            r = c.patch(f"{repo}/git/refs/heads/{S.ledger_branch}", json={"sha": commit["sha"], "force": False})
            if r.status_code == 200:
                return commit["sha"]
            if r.status_code == 422 and attempt < 2:  # someone else advanced the branch; rebuild on the new head
                continue
            r.raise_for_status()
    raise RuntimeError("ledger push failed")

