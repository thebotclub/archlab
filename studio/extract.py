"""Child process: file bytes on stdin, file extension as argv[1], plain text on stdout.

Run only via studio.attachments.extract. Limits itself (address space, CPU, output size) before touching
the input, so a hostile PDF or zip bomb dies here, not in the web process. Office files are zips of XML,
read with the stdlib (expat: no external entities, billion-laughs protection)."""
import csv
import io
import json
import sys
import zipfile
from xml.etree import ElementTree as ET

MAX_OUT = 400_000
MAX_MEMBER = 20 * 1024 * 1024     # uncompressed bytes read from any one zip member
MAX_UNZIPPED = 80 * 1024 * 1024   # uncompressed bytes read from one archive in total
TEXT_EXT = {".txt", ".md", ".csv", ".tsv", ".json", ".jsonl", ".py", ".yaml", ".yml", ".toml", ".tex", ".bib", ".rtf"}


def _limits() -> None:
    try:
        import resource
    except ImportError:  # not Linux (local tests on Windows)
        return
    resource.setrlimit(resource.RLIMIT_AS, (1536 * 2**20, 1536 * 2**20))
    resource.setrlimit(resource.RLIMIT_CPU, (45, 45))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))  # no file writes
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))


class Budget:
    def __init__(self):
        self.left = MAX_UNZIPPED

    def read(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
        n = min(MAX_MEMBER, self.left)
        with zf.open(info) as f:
            data = f.read(n + 1)
        if len(data) > n:
            raise ValueError(f"{info.filename}: uncompressed size over limit")
        self.left -= len(data)
        return data


def _xml_text(data: bytes, tags: set[str], para: str | None = None) -> str:
    out, buf = [], []
    for _, el in ET.iterparse(io.BytesIO(data), events=("end",)):
        local = el.tag.rsplit("}", 1)[-1]
        if local in tags and el.text:
            buf.append(el.text)
        elif para and local == para:
            out.append("".join(buf))
            buf = []
        el.clear()
    if buf:
        out.append("".join(buf))
    return "\n".join(x for x in out if x.strip())


def docx(data: bytes, b: Budget) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = [n for n in zf.namelist() if n == "word/document.xml" or n.startswith(("word/footnotes", "word/endnotes"))]
        return "\n\n".join(_xml_text(b.read(zf, zf.getinfo(n)), {"t"}, "p") for n in names)


def pptx(data: bytes, b: Budget) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        slides = sorted((n for n in zf.namelist() if n.startswith("ppt/slides/slide") and n.endswith(".xml")),
                        key=lambda n: int("".join(c for c in n if c.isdigit()) or 0))
        return "\n\n".join(f"--- slide {i} ---\n" + _xml_text(b.read(zf, zf.getinfo(n)), {"t"}, "p")
                           for i, n in enumerate(slides, 1))


def xlsx(data: bytes, b: Budget, max_rows: int = 2000) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = set(zf.namelist())
        shared = []
        if "xl/sharedStrings.xml" in names:
            for _, el in ET.iterparse(io.BytesIO(b.read(zf, zf.getinfo("xl/sharedStrings.xml"))), events=("end",)):
                if el.tag.rsplit("}", 1)[-1] == "si":
                    shared.append("".join(t.text or "" for t in el.iter() if t.tag.rsplit("}", 1)[-1] == "t"))
                    el.clear()
        sheet_names = []
        if "xl/workbook.xml" in names:
            root = ET.fromstring(b.read(zf, zf.getinfo("xl/workbook.xml")))
            sheet_names = [s.get("name") for s in root.iter() if s.tag.rsplit("}", 1)[-1] == "sheet"]
        sheets = sorted((n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")),
                        key=lambda n: int("".join(c for c in n if c.isdigit()) or 0))
        out = []
        for i, n in enumerate(sheets):
            title = sheet_names[i] if i < len(sheet_names) else n
            rows, row, nrows = [], [], 0
            for _, el in ET.iterparse(io.BytesIO(b.read(zf, zf.getinfo(n))), events=("end",)):
                tag = el.tag.rsplit("}", 1)[-1]
                if tag == "c":
                    v = next((x.text for x in el if x.tag.rsplit("}", 1)[-1] == "v"), None)
                    if el.get("t") == "s" and v is not None and v.isdigit() and int(v) < len(shared):
                        v = shared[int(v)]
                    elif el.get("t") == "inlineStr":
                        v = "".join(t.text or "" for t in el.iter() if t.tag.rsplit("}", 1)[-1] == "t")
                    row.append(v or "")
                elif tag == "row":
                    nrows += 1
                    if nrows <= max_rows:
                        rows.append(row)
                    row = []
                    el.clear()
            buf = io.StringIO()
            csv.writer(buf).writerows(rows)
            more = f"\n[... {nrows - max_rows} more rows ...]" if nrows > max_rows else ""
            out.append(f"--- sheet: {title} ({nrows} rows) ---\n{buf.getvalue()}{more}")
        return "\n\n".join(out)


def pdf(data: bytes) -> str:
    from pypdf import PdfReader
    r = PdfReader(io.BytesIO(data))
    out, n = [], 0
    for i, page in enumerate(r.pages, 1):
        t = page.extract_text() or ""
        out.append(f"--- page {i} ---\n{t}")
        n += len(t)
        if n > MAX_OUT:
            break
    return "\n".join(out)


def ipynb(data: bytes) -> str:
    nb = json.loads(data)
    return "\n\n".join(f"[{c.get('cell_type')}]\n" + "".join(c.get("source") or []) for c in nb.get("cells", []))


def zip_listing(data: bytes, b: Budget) -> str:
    """One level: the file list, plus the text of text-like and Office members."""
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        out.append(f"{len(infos)} files:\n" + "\n".join(f"  {i.filename} ({i.file_size:,} bytes)" for i in infos[:500]))
        for i in infos:
            if sum(map(len, out)) > MAX_OUT:
                break
            e = "." + i.filename.rsplit(".", 1)[-1].lower() if "." in i.filename else ""
            if e not in TEXT_EXT | {".docx", ".pptx", ".xlsx", ".pdf", ".ipynb"}:
                continue
            try:
                body = convert(e, b.read(zf, i), b)
            except Exception as ex:  # noqa: BLE001 - one bad member must not lose the rest
                body = f"[could not read: {type(ex).__name__}]"
            out.append(f"\n=== {i.filename} ===\n{body[:50_000]}")
    return "\n".join(out)


def convert(e: str, data: bytes, b: Budget) -> str:
    if e in TEXT_EXT:
        return data.decode("utf-8", "replace")
    if e == ".docx":
        return docx(data, b)
    if e == ".pptx":
        return pptx(data, b)
    if e == ".xlsx":
        return xlsx(data, b)
    if e == ".pdf":
        return pdf(data)
    if e == ".ipynb":
        return ipynb(data)
    if e == ".zip":
        return zip_listing(data, b)
    raise ValueError(f"no text extractor for {e}; save it as .docx/.xlsx/.pdf for the agents to read it")


def main() -> None:
    _limits()
    data = sys.stdin.buffer.read()
    text = convert(sys.argv[1].lower(), data, Budget())
    sys.stdout.buffer.write(text[:MAX_OUT].encode("utf-8", "replace"))


if __name__ == "__main__":
    main()
