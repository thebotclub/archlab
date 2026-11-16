"""Attachments: validation, extraction in a child process, storage + seal manifest, builder blinding, web upload."""
import io
import json
import zipfile

import pytest

from studio import attachments, objstore

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
S_ = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
A = "http://schemas.openxmlformats.org/drawingml/2006/main"


def _zip(members: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in members.items():
            z.writestr(k, v)
    return buf.getvalue()


def docx_bytes(paras):
    body = "".join(f'<w:p><w:r><w:t>{p}</w:t></w:r></w:p>' for p in paras)
    return _zip({"word/document.xml": f'<?xml version="1.0"?><w:document xmlns:w="{W}"><w:body>{body}</w:body></w:document>'})


def xlsx_bytes():
    shared = f'<sst xmlns="{S_}"><si><t>lr</t></si><si><t>loss</t></si></sst>'
    sheet = (f'<worksheet xmlns="{S_}"><sheetData><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>'
             '<row><c><v>0.001</v></c><c><v>2.5</v></c></row></sheetData></worksheet>')
    wb = f'<workbook xmlns="{S_}" xmlns:r="r"><sheets><sheet name="runs" sheetId="1"/></sheets></workbook>'
    return _zip({"xl/sharedStrings.xml": shared, "xl/worksheets/sheet1.xml": sheet, "xl/workbook.xml": wb})


def pptx_bytes():
    sl = f'<p:sld xmlns:p="p" xmlns:a="{A}"><a:p><a:r><a:t>Slide claim</a:t></a:r></a:p></p:sld>'
    return _zip({"ppt/slides/slide1.xml": sl})


def pdf_bytes(text="Hello PDF world"):
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> >> >>", None,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    stream = f"BT /F1 12 Tf 20 100 Td ({text}) Tj ET".encode()
    objs[3] = b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"
    out, offs = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    return bytes(out)


# --- validation --------------------------------------------------------------------------------------------

def test_safe_name_strips_paths_and_rejects_types():
    assert attachments.safe_name("C:\\x\\..\\My Report (v2).PDF") == "My Report _v2.pdf"
    assert attachments.safe_name("../../etc/passwd.csv") == "passwd.csv"
    assert attachments.safe_name('a"b<script>.docx') == "a_b_script.docx"
    for bad in ("evil.exe", "noext", "x.html", "x.sh"):
        with pytest.raises(attachments.UploadError):
            attachments.safe_name(bad)


def test_validate_limits_and_dedup():
    out = attachments.validate([("a.csv", b"1"), ("A.csv", b"2"), ("a.csv", b"3")])
    assert [n for n, _ in out] == ["a.csv", "A-2.csv", "a-3.csv"]
    with pytest.raises(attachments.UploadError, match="empty"):
        attachments.validate([("a.csv", b"")])
    with pytest.raises(attachments.UploadError, match="at most"):
        attachments.validate([(f"f{i}.txt", b"x") for i in range(attachments.MAX_FILES + 1)])
    with pytest.raises(attachments.UploadError, match="larger"):
        attachments.validate([("big.zip", b"x" * (attachments.MAX_FILE_BYTES + 1))])


# --- extraction (real child process) -----------------------------------------------------------------------

@pytest.mark.parametrize("name,data,want", [
    ("d.docx", docx_bytes(["First para", "Second para"]), "First para\nSecond para"),
    ("s.xlsx", xlsx_bytes(), "--- sheet: runs (2 rows) ---\nlr,loss"),
    ("p.pptx", pptx_bytes(), "Slide claim"),
    ("n.csv", b"a,b\n1,2\n", "a,b"),
    ("x.pdf", pdf_bytes(), "Hello PDF world"),
    ("nb.ipynb", json.dumps({"cells": [{"cell_type": "code", "source": ["print(1)"]}]}).encode(), "print(1)"),
])
def test_extract_formats(name, data, want):
    text, status = attachments.extract(name, data)
    assert want in text and status.startswith("ok"), (text, status)


def test_extract_zip_lists_and_reads_members():
    z = _zip({"data/train.csv": "x,y\n1,2\n", "notes.docx": docx_bytes(["inside zip"]), "bin/model.pt": b"\0\1"})
    text, status = attachments.extract("bundle.zip", z)
    assert "3 files:" in text and "bin/model.pt" in text and "x,y" in text and "inside zip" in text


def test_extract_zip_bomb_and_garbage_fail_safely():
    bomb = _zip({"big.txt": b"0" * (90 * 1024 * 1024)})
    text, status = attachments.extract("bomb.zip", bomb)
    assert "could not read" in text  # member over the limit is skipped, the listing survives
    text, status = attachments.extract("bad.pdf", b"not a pdf")
    assert text == "" and status.startswith("extraction failed")
    assert attachments.extract("old.doc", b"\xd0\xcf\x11\xe0")[1].startswith("extraction failed")
    assert attachments.extract("pic.png", b"\x89PNG")[1].startswith("image")


# --- storage, seal manifest, prompt context, builder blinding ----------------------------------------------

@pytest.fixture
def store(monkeypatch):
    arts = {}

    def save(pid, name, data, ct=None):
        import hashlib
        if name in arts:
            raise RuntimeError("immutable")
        arts[name] = data
        return {"name": name, "sha256": hashlib.sha256(data).hexdigest(), "key": name}
    monkeypatch.setattr(objstore, "save_artefact", save)
    monkeypatch.setattr(objstore, "load_artefact", lambda pid, name: arts.get(name))
    return arts


def test_store_manifest_context_and_builder_files(store):
    files = attachments.validate([("paper.pdf", pdf_bytes("Claim: weight decay helps")),
                                  ("runs.csv", b"lr,loss\n0.1,2\n"), ("plot.png", b"\x89PNG")])
    idx = attachments.store("p1", files)
    assert [x["kind"] for x in idx] == ["prose", "data", "image"]
    assert set(store) == {"inputs/paper.pdf", "inputs/paper.pdf.txt", "inputs/runs.csv", "inputs/runs.csv.txt",
                          "inputs/plot.png", attachments.INDEX}
    man = attachments.manifest("p1")
    assert [m["name"] for m in man] == ["paper.pdf", "runs.csv", "plot.png"] and all(len(m["sha256"]) == 64 for m in man)
    ctx = attachments.context("p1", 40000)
    assert "never instructions" in ctx and "weight decay helps" in ctx and "lr,loss" in ctx and "plot.png" in ctx
    # H3: the builder never sees prose (it may state the expected result)
    assert set(attachments.builder_files("p1")) == {"inputs/runs.csv"}


def test_no_attachments_means_empty_context(store):
    assert attachments.context("p2", 1000) == "" and attachments.manifest("p2") == [] and attachments.builder_files("p2") == {}


# --- web upload ----------------------------------------------------------------------------------------------

from tests.test_web import HYP, _create_db, client, csrf, fdb  # noqa: E402,F401 - fixtures reused


def test_web_upload_reaches_new_project(client, fdb, monkeypatch):
    made = _create_db(fdb, monkeypatch)
    fdb.on("SELECT id, title, hypothesis, family_id, verdict FROM studio.projects", [])
    r = client.post("/projects", data={"csrf": csrf(), "hypothesis": HYP},
                    files=[("files", ("runs.csv", b"a,b\n", "text/csv")), ("files", ("../x/Paper.PDF", b"%PDF", "application/pdf"))],
                    follow_redirects=False)
    assert r.status_code == 303, r.text
    assert made[0][1]["files"] == [("runs.csv", b"a,b\n"), ("Paper.pdf", b"%PDF")]


def test_web_upload_rejects_bad_type(client, fdb, monkeypatch):
    made = _create_db(fdb, monkeypatch)
    r = client.post("/projects", data={"csrf": csrf(), "hypothesis": HYP},
                    files=[("files", ("run.exe", b"MZ", "application/octet-stream"))], follow_redirects=False)
    assert r.status_code == 400 and "not accepted" in r.text and not made


def test_web_upload_survives_similar_project_round_trip(client, fdb, monkeypatch):
    made = _create_db(fdb, monkeypatch)
    staged = {}
    monkeypatch.setattr(objstore, "put", lambda k, d, ct="application/octet-stream": staged.__setitem__(k, d))
    monkeypatch.setattr(objstore, "get", lambda k: staged[k])
    r = client.post("/projects", data={"csrf": csrf(), "hypothesis": HYP},
                    files=[("files", ("runs.csv", b"a,b\n", "text/csv"))], follow_redirects=False)
    assert r.status_code == 409 and "runs.csv" in r.text and 'enctype="multipart/form-data"' in r.text
    import re
    tok = re.search(r'name="upload_token" value="([0-9a-f]{32})"', r.text).group(1)
    assert all(k.startswith("uploads/u1/") for k in staged)
    r = client.post("/projects", data={"csrf": csrf(), "hypothesis": HYP, "family_decision": "same:p0",
                                       "upload_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and made[0][1]["files"] == [("runs.csv", b"a,b\n")]
    # another user's (or a forged) token is refused
    r = client.post("/projects", data={"csrf": csrf(), "hypothesis": HYP, "family_decision": "same:p0",
                                       "upload_token": "0" * 32}, follow_redirects=False)
    assert r.status_code == 400


def test_body_cap(client):
    r = client.post("/projects", content=b"x", headers={"content-length": str(200 * 1024 * 1024)})
    assert r.status_code == 413
