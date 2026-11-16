"""Git-compatible tree hash of a harness directory (what `git write-tree` would give for it).
Lets anyone verify the sealed harness with plain git: `git hash-object`/`git write-tree`."""
import hashlib
import io
import tarfile


def _blob(data: bytes) -> bytes:
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).digest()


def _tree(entries: dict) -> bytes:
    # entries: name -> bytes (file) | dict (subtree). Git sorts trees as if their name ends with "/".
    items = []
    for name, val in entries.items():
        if isinstance(val, dict):
            items.append((name + "/", b"40000 " + name.encode() + b"\x00" + _tree(val)))
        else:
            items.append((name, b"100644 " + name.encode() + b"\x00" + _blob(val)))
    body = b"".join(v for _, v in sorted(items, key=lambda x: x[0].encode()))
    return hashlib.sha1(b"tree %d\x00" % len(body) + body).digest()


def tree_hash(files: dict[str, bytes]) -> str:
    root: dict = {}
    for path, data in files.items():
        parts = [p for p in path.split("/") if p]
        node = root
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = data
    return _tree(root).hex()


def files_from_tar(blob: bytes, prefix: str = "") -> dict[str, bytes]:
    out = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
        for m in t.getmembers():
            if not m.isfile():
                continue
            name = m.name.lstrip("./")
            if prefix and not name.startswith(prefix):
                continue
            name = name[len(prefix):] if prefix else name
            if not name or "__pycache__" in name or name.endswith(".pyc"):
                continue
            out[name] = t.extractfile(m).read()
    return out


def tar_files(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as t:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size = len(files[name])
            info.mtime = 0
            info.mode = 0o644
            t.addfile(info, io.BytesIO(files[name]))
    return buf.getvalue()
