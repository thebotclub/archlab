"""Public research site (archlab.app): static pages built ONLY from owner-approved public reports,
deployed to Cloudflare Pages by direct upload. Public readers never touch the home rack."""
import base64
import html
import json
import mimetypes
from datetime import datetime, timezone
from pathlib import Path

from urllib.parse import urlsplit

import blake3
import httpx
import markdown
import nh3

from . import db, integrity
from .config import S, secret

CF = "https://api.cloudflare.com/client/v4"
PROJECT = "archlab"

STATIC_DIR = Path(__file__).resolve().parent / "static"
# Explicit types: mimetypes on some hosts does not know .woff2 (it would ship as application/octet-stream).
STATIC_TYPES = {".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8"}

# Brand: thebot.club family (ink / offwhite / lime, Inter + JetBrains Mono, hairlines, small radii).
# Fonts are self-hosted from /static/fonts (OFL), never a CDN: both CSPs allow font-src 'self' only.
CSS = """
@font-face{font-family:Inter;font-style:normal;font-weight:400;font-display:swap;src:url(/static/fonts/inter-latin-400-normal.woff2) format("woff2")}
@font-face{font-family:Inter;font-style:normal;font-weight:500;font-display:swap;src:url(/static/fonts/inter-latin-500-normal.woff2) format("woff2")}
@font-face{font-family:Inter;font-style:normal;font-weight:600;font-display:swap;src:url(/static/fonts/inter-latin-600-normal.woff2) format("woff2")}
@font-face{font-family:"JetBrains Mono";font-style:normal;font-weight:500;font-display:swap;src:url(/static/fonts/jetbrains-mono-latin-500-normal.woff2) format("woff2")}
:root{--ink:#0b0e14;--panel:#10141b;--panel2:#161b24;--fg:#f2f2ec;--body:#b9bcb4;--muted:#979b92;
  --line:rgba(242,242,236,.12);--line2:rgba(242,242,236,.22);--lime:#c8ff4a;--lime-dim:rgba(200,255,74,.1);
  --amber:#f5a524;--green:#22c55e;--red:#f87171;--accent:var(--lime);
  --sans:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  --mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color-scheme:dark}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%;background:var(--ink)}
body{margin:0;background:var(--ink);color:var(--body);font:400 16px/1.65 var(--sans);overflow-wrap:break-word;
  -webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
::selection{background:var(--lime);color:var(--ink)}
.wrap{max-width:760px;margin:0 auto;padding:40px 24px 96px}
header.site{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:14px 28px;
  border-bottom:1px solid var(--line);padding-bottom:20px;margin-bottom:56px}
header.site a{color:var(--fg);text-decoration:none}
.brand{display:inline-flex;align-items:center;gap:11px;font:500 21px/1 var(--sans);letter-spacing:-.02em;color:var(--fg)}
.brand svg{display:block;flex:none}.brand .dot{color:var(--lime)}
.brand .tag{font:500 11px/1 var(--mono);letter-spacing:.15em;text-transform:uppercase;color:var(--lime);
  border:1px solid rgba(200,255,74,.35);border-radius:4px;padding:5px 7px 4px;margin-left:2px}
nav{display:flex;flex-wrap:wrap;gap:6px 22px}
nav a{font:500 14px/1.4 var(--sans);color:var(--muted)!important;transition:color .15s}
nav a:hover{color:var(--fg)!important}
h1,h2,h3{color:var(--fg);font-weight:500;letter-spacing:-.02em}
h1{font-size:clamp(30px,5.4vw,44px);line-height:1.1;margin:0 0 16px}
h2{font-size:22px;line-height:1.3;margin:48px 0 12px}
h3{font-size:17px;line-height:1.35;margin:30px 0 8px}
b,strong{color:var(--fg);font-weight:600}
.eyebrow{font:500 12px/1.4 var(--mono);letter-spacing:.15em;text-transform:uppercase;color:var(--lime);margin:0 0 18px}
p.lede{font-size:19px;line-height:1.6;color:var(--body);margin:0 0 36px;max-width:640px}
a{color:var(--lime);text-decoration:underline;text-decoration-color:rgba(200,255,74,.4);text-underline-offset:3px;text-decoration-thickness:1px}
a:hover{text-decoration-color:var(--lime)}
a:focus-visible,button:focus-visible,.btn:focus-visible{outline:2px solid var(--lime);outline-offset:2px;border-radius:4px}
.post{padding:28px 0;border-top:1px solid var(--line)}
.post h2{margin:8px 0 8px;font-size:22px}.post h2 a{color:var(--fg);text-decoration:none}.post h2 a:hover{color:var(--lime)}
.meta{font:500 12px/1.9 var(--mono);color:var(--muted);letter-spacing:.04em}
.chip{display:inline-block;font:500 10.5px/1 var(--mono);letter-spacing:.12em;text-transform:uppercase;vertical-align:1px;
  padding:5px 8px 4px;border-radius:4px;background:var(--lime-dim);color:var(--lime);border:1px solid rgba(200,255,74,.3);margin-right:8px}
.chip.REFUTED{background:rgba(239,68,68,.1);color:var(--red);border-color:rgba(239,68,68,.35)}
.chip.INCONCLUSIVE,.chip.INSTRUMENT_SUSPECT,.chip.CONTESTED{background:rgba(245,165,36,.1);color:var(--amber);border-color:rgba(245,165,36,.35)}
table{border-collapse:collapse;width:100%;font:14px/1.5 var(--sans);margin:18px 0}
th{font:500 11px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
th,td{border-bottom:1px solid var(--line);padding:9px 10px;text-align:left;vertical-align:top}
td{overflow-wrap:anywhere}
code,pre{font:500 13px/1.55 var(--mono)}
code{color:var(--fg)}
pre{background:var(--panel);border:1px solid var(--line);padding:14px 16px;border-radius:6px;overflow:auto}
blockquote{margin:0;padding-left:16px;border-left:2px solid var(--lime);color:var(--body)}
hr{border:0;border-top:1px solid var(--line);margin:32px 0}
footer{margin-top:80px;padding-top:22px;border-top:1px solid var(--line);font:13px/1.6 var(--sans);color:var(--muted)}
footer .credit{margin:14px 0 0;font:500 11px/1 var(--mono);letter-spacing:.15em;text-transform:uppercase}
footer .credit a{color:var(--muted);text-decoration:none}footer .credit a:hover{color:var(--fg)}
footer .credit .dot{color:var(--lime)}
@media (max-width:640px){.wrap{padding:24px 16px 72px}header.site{margin-bottom:36px}nav{gap:4px 18px}h2{margin-top:40px}p.lede{font-size:17px}}
"""

# The mark (a solid lime square sealed over an offset outline copy) inline, so the header costs no request.
MARK_SVG = ('<svg viewBox="0 0 24 24" width="24" height="24" aria-hidden="true" focusable="false">'
            '<rect x="10.83" y="10.83" width="12.42" height="12.42" fill="none" stroke="#c8ff4a" stroke-width="1.5"/>'
            '<rect width="13.92" height="13.92" fill="#c8ff4a"/></svg>')
ICON_LINKS = ('<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">'
              '<link rel="apple-touch-icon" href="/static/apple-touch-icon.png"><meta name="theme-color" content="#0b0e14">')


def brand(tag: str = "") -> str:
    """Header wordmark: mark + lowercase "arch.lab", plus an optional mono tag (e.g. "studio")."""
    t = f'<span class="tag">{html.escape(tag)}</span>' if tag else ""
    label = f"ArchLab {tag.title()}" if tag else "ArchLab"
    return (f'<a class="brand" href="/" aria-label="{html.escape(label)} home">'
            f'{MARK_SVG}<span>arch<span class="dot">.</span>lab</span>{t}</a>')


def static_files() -> dict[str, bytes]:
    """Files under studio/static of an allowed type (as the app serves them), keyed by public path.
    Dotfiles and unknown types (.DS_Store, editor backups, source maps) are never published."""
    return {"/static/" + f.relative_to(STATIC_DIR).as_posix(): f.read_bytes()
            for f in sorted(STATIC_DIR.rglob("*"))
            if f.is_file() and f.suffix.lower() in STATIC_TYPES
            and not any(p.startswith(".") for p in f.relative_to(STATIC_DIR).parts)}


# --- Markdown -> safe HTML (review H9). Raw HTML in the source is escaped (never passed through), and the
# rendered HTML is then cleaned against a strict allowlist. Used by the app (REPORT.md) and the site (posts).
MD_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "ul", "ol", "li", "table", "thead", "tbody", "tr", "th", "td",
           "code", "pre", "em", "strong", "a", "blockquote", "hr", "br"}
MD_ATTRS = {"a": {"href"}}
URL_SCHEMES = {"http", "https", "mailto"}


class _NoRawHtml(markdown.Extension):
    def extendMarkdown(self, md):  # noqa: N802 (Python-Markdown API)
        md.preprocessors.deregister("html_block")
        md.inlinePatterns.deregister("html")


def _href_filter(tag: str, attr: str, value: str) -> str | None:
    if tag == "a" and attr == "href":
        return value if urlsplit(value.strip()).scheme.lower() in URL_SCHEMES else None
    return value


def sanitize_html(fragment: str) -> str:
    return nh3.clean(fragment, tags=MD_TAGS, attributes=MD_ATTRS, url_schemes=URL_SCHEMES,
                     attribute_filter=_href_filter, link_rel="noopener noreferrer", strip_comments=True,
                     generic_attribute_prefixes=set(), tag_attribute_values={}, set_tag_attribute_values={})


def render_md(text: str) -> str:
    return sanitize_html(markdown.markdown(text or "", extensions=["tables", "fenced_code", _NoRawHtml()]))


# Cloudflare Pages response headers (direct-upload deployments take `_headers` as its own form field).
SITE_CSP = ("default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; form-action 'none'; "
            "frame-ancestors 'none'; base-uri 'none'")
HEADERS_FILE = f"""/*
  Content-Security-Policy: {SITE_CSP}
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  X-Frame-Options: DENY
/static/*
  Cache-Control: public, max-age=86400
"""


def verdict_label(v: str | None) -> str:
    return (v or "").replace("_", " ").title()


def chip(v: str | None, qualifier: str | None = None) -> str:
    out = f'<span class="chip {html.escape(v or "")}">{html.escape(verdict_label(v))}</span>'
    if qualifier:
        out += f'<span class="chip CONTESTED">{html.escape(qualifier.title())}</span>'
    return out


def tally_line(rows: list[dict]) -> str:
    """rows from `SELECT doc->>'verdict' AS v, count(*) AS n FROM studio.seals WHERE stage='final' GROUP BY 1`."""
    counts = {(r.get("v") or ""): int(r.get("n") or 0) for r in rows}
    total = sum(counts.values())
    sup, ref = counts.get("SUPPORTED", 0), counts.get("REFUTED", 0)
    return f"{total} projects pre-registered: {sup} supported, {ref} refuted, {total - sup - ref} other"


def final_or_none(pid: str) -> dict | None:
    try:
        return integrity.final_record(pid)
    except NotImplementedError:  # core integrity work not merged yet: treat as "no final record"
        return None


def _page(title: str, body: str) -> str:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title>
<link rel="stylesheet" href="/style.css">{ICON_LINKS}<meta name="description" content="ArchLab: pre-registered computational research.">
</head><body><div class="wrap"><header class="site">{brand()}
<nav><a href="/">Research</a><a href="/method/">Method</a><a href="https://github.com/{S.ledger_repo}">Ledger</a></nav></header>
{body}<footer>Every prediction here was sealed and independently timestamped before any experiment ran.
Verdicts are computed by a sealed script, not written by people. <a href="/method/">How this works</a>.
<p class="credit"><a href="https://thebot.club">by thebot<span class="dot">.</span>club</a></p></footer></div></body></html>"""


METHOD = """<p class="eyebrow">How it works</p><h1>Method</h1><p class="lede">How a hypothesis becomes a verdict at ArchLab.</p>
<h2>1. Frame and search</h2><p>A hypothesis is turned into one falsifiable claim, and prior work is searched so we do not
re-test what is already known. If the claim looks like an earlier one, the two are linked as one family and every
report lists its relatives and their verdicts.</p>
<h2>2. Pre-register and seal</h2><p>Predictions, thresholds, seeds, controls, a positive control and the exact decision
script are fixed before any code exists, and reviewed once before sealing. A cryptographic commitment to them is
published to a public, append-only ledger and timestamped by two independent RFC&nbsp;3161 authorities and by
OpenTimestamps (Bitcoin). Git dates are not used as evidence.</p>
<h2>3. Build, then prove the instrument can fail</h2><p>An agent builds the experiment from a specification that contains
no predictions or thresholds. Before anything runs at scale, mechanical checks shuffle the targets and zero the inputs,
and the controls are checked against their sealed expectations; if anything fails, nothing is run. The code and
container are then sealed a second time. Evaluation data comes from a secret salt the builder never sees.</p>
<h2>4. Run and decide</h2><p>Compute only accepts jobs whose code and container match the second seal, and the experiment
code runs without network access. Every launch and every result is logged in an append-only, hash-chained log; a seed
that produced a result is never re-run. The verdict comes from the sealed script. A claim that something does
<em>not</em> happen also needs its positive control to show the effect where it is known to exist; otherwise the
verdict is <em>instrument suspect</em>. The verdict and the hash of every result are committed to the ledger.</p>
<h2>5. Attack</h2><p>Two reviewers from different model providers review the code blind, then the results. Each is
first tested on a different experiment with a hidden defect and must point to it by file and line; a reviewer that
misses it carries no weight. If one calibrated reviewer finds a critical defect, the result is marked
<em>contested</em> and is not published until the dispute is resolved on the record.</p>
<h2>6. Publish and verify</h2><p>Every project commits its final verdict, published or not. Publishing reveals the sealed
documents, salts, raw results and launch log, so anyone can recompute the verdict with
<code>tools/verify.py</code>.</p>
<h2>Verdicts</h2><p><span class="chip">Supported</span> every sealed prediction held.
<span class="chip REFUTED">Refuted</span> at least one did not.
<span class="chip INCONCLUSIVE">Inconclusive</span> too few valid runs.
<span class="chip INSTRUMENT_SUSPECT">Instrument suspect</span> the experiment itself failed its checks.</p>"""


def build() -> dict[str, bytes]:
    posts = db.q("""SELECT po.*, p.id AS pid FROM studio.posts po JOIN studio.projects p ON p.id=po.project_id
                    WHERE po.status IN ('approved','published') AND p.visibility='public' ORDER BY po.updated_at DESC""")
    files = {**static_files(), "/style.css": CSS.encode(), "/method/index.html": _page("Method · ArchLab", METHOD).encode(),
             "/_headers": HEADERS_FILE.encode()}
    items = []
    for po in posts:
        rec = final_or_none(po["pid"])
        if not rec:  # the verdict must come from the committed final record (C1), never projects.verdict
            continue
        vchip = chip(rec.get("verdict"), rec.get("qualifier"))
        date = (po["published_at"] or datetime.now(timezone.utc)).strftime("%d %b %Y")
        seals = db.q("SELECT stage, commitment, ledger_commit FROM studio.seals WHERE project_id=%s ORDER BY stage", po["pid"])
        seal_html = "".join(f"<tr><td>{html.escape(s['stage'])}</td><td><code>{html.escape(s['commitment'][:24])}…</code></td>"
                            f"<td><a href=\"https://github.com/{S.ledger_repo}/commit/{html.escape(s['ledger_commit'] or '')}\">ledger</a></td></tr>"
                            for s in seals)
        body = render_md(po["body_md"])
        page = (f"<p class=meta>{vchip}{date}</p>"
                f"{body}<h2>Seals</h2><table><tr><th>Stage</th><th>Commitment</th><th></th></tr>{seal_html}</table>")
        files[f"/r/{po['pid']}/index.html"] = _page(f"{po['title']} · ArchLab", page).encode()
        items.append(f"<div class=post><p class=meta>{vchip}{date}</p>"
                     f"<h2><a href=\"/r/{html.escape(po['pid'])}/\">{html.escape(po['title'])}</a></h2>"
                     f"<p>{html.escape(po['summary'])}</p></div>")
    # every project with a final commitment counts, private ones included (H6: unpublished results are visible)
    tally = tally_line(db.q("SELECT doc->>'verdict' AS v, count(*) AS n FROM studio.seals WHERE stage='final' GROUP BY 1"))
    intro = ("<p class=eyebrow>ArchLab research</p><h1>Pre-registered research, sealed before it runs.</h1><p class=lede>ArchLab tests hypotheses about machine learning "
             "and computation. Each result below was predicted, sealed and timestamped before the experiment existed.</p>"
             f"<p class=meta>{html.escape(tally)}</p>")
    files["/index.html"] = _page("ArchLab", intro + ("".join(items) or "<p class=meta>First results are on their way.</p>")).encode()
    files["/404.html"] = _page("Not found · ArchLab", "<h1>Not found</h1>").encode()
    return files


def _hash(content: bytes, path: str) -> str:
    ext = path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""
    return blake3.blake3((base64.b64encode(content).decode() + ext).encode()).hexdigest()[:32]


def _content_type(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return STATIC_TYPES.get(ext) or mimetypes.guess_type(path)[0] or "application/octet-stream"


def deploy(files: dict[str, bytes]) -> str:
    files = dict(files)
    special = {name: files.pop(f"/{name}") for name in ("_headers", "_redirects") if f"/{name}" in files}
    acc = secret("ARCHLAB_CF_ACCOUNT_ID")
    h = {"Authorization": f"Bearer {secret('ARCHLAB_CF_TOKEN')}"}
    with httpx.Client(timeout=60) as c:
        if c.get(f"{CF}/accounts/{acc}/pages/projects/{PROJECT}", headers=h).status_code == 404:
            c.post(f"{CF}/accounts/{acc}/pages/projects", headers=h,
                   json={"name": PROJECT, "production_branch": "main"}).raise_for_status()
        jwt = c.get(f"{CF}/accounts/{acc}/pages/projects/{PROJECT}/upload-token", headers=h).raise_for_status().json()["result"]["jwt"]
        jh = {"Authorization": f"Bearer {jwt}"}
        manifest = {p: _hash(b, p) for p, b in files.items()}
        missing = c.post(f"{CF}/pages/assets/check-missing", headers=jh,
                         json={"hashes": list(set(manifest.values()))}).raise_for_status().json()["result"]
        payload = [{"key": manifest[p], "value": base64.b64encode(b).decode(), "base64": True,
                    "metadata": {"contentType": _content_type(p)}}
                   for p, b in files.items() if manifest[p] in set(missing)]
        if payload:
            c.post(f"{CF}/pages/assets/upload", headers=jh, json=payload).raise_for_status()
        c.post(f"{CF}/pages/assets/upsert-hashes", headers=jh, json={"hashes": list(set(manifest.values()))}).raise_for_status()
        form = {"manifest": (None, json.dumps(manifest)), "branch": (None, "main")}
        form.update({name: (name, body) for name, body in special.items()})  # as wrangler sends them
        r = c.post(f"{CF}/accounts/{acc}/pages/projects/{PROJECT}/deployments", headers=h, files=form)
        r.raise_for_status()
        return r.json()["result"]["url"]


def publish_all() -> str:
    url = deploy(build())
    db.q("UPDATE studio.posts SET status='published', published_at=coalesce(published_at, now()), updated_at=now() WHERE status='approved'")
    db.event(None, "audit", f"public site deployed: {url}")
    return url
