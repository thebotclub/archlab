"""Regenerate the ArchLab brand assets in studio/static (logo.svg, favicon.svg, mark.svg, apple-touch-icon.png).

The wordmark is set in Inter 500 and converted to outlines, so logo.svg renders the same everywhere (an SVG
loaded through <img> cannot fetch web fonts). Needs fontTools + brotli (woff2) and Pillow:
    python tools/gen_brand.py
"""
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from PIL import Image, ImageDraw

STATIC = Path(__file__).resolve().parent.parent / "studio" / "static"
INK, OFF, LIME = "#0b0e14", "#f2f2ec", "#c8ff4a"


def mark(x: float, y: float, s: float, stroke: float) -> str:
    """The thebot.club 'sealed copy' motif: a solid lime square over a lime outline square offset down-right."""
    o, w = s * 0.42, s * 0.58  # offset and square size, as fractions of the mark box
    h = stroke / 2
    return (f'<rect x="{x + o + h:g}" y="{y + o + h:g}" width="{w - stroke:g}" height="{w - stroke:g}" fill="none" '
            f'stroke="{LIME}" stroke-width="{stroke:g}"/>'
            f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{w:g}" fill="{LIME}"/>')


def wordmark(x: float, baseline: float, size: float) -> tuple[str, float]:
    font = TTFont(STATIC / "fonts" / "inter-latin-500-normal.woff2")
    gs, cmap, hmtx = font.getGlyphSet(), font.getBestCmap(), font["hmtx"]
    scale = size / font["head"].unitsPerEm
    track = -0.02 * size
    out, pen_x = [], x
    for ch in "arch.lab":
        name = cmap[ord(ch)]
        sp = SVGPathPen(gs)
        gs[name].draw(TransformPen(sp, (scale, 0, 0, -scale, pen_x, baseline)))
        out.append(f'<path fill="{LIME if ch == "." else OFF}" d="{sp.getCommands()}"/>')
        pen_x += hmtx[name][0] * scale + track
    return "".join(out), pen_x - track


def main() -> None:
    words, end = wordmark(44, 29, 26)
    w = round(end + 2)
    (STATIC / "logo.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} 40" width="{w}" height="40" role="img" '
        f'aria-label="arch.lab">{mark(2, 4, 32, 1.5)}{words}</svg>\n', encoding="utf-8")
    (STATIC / "mark.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">{mark(0, 0, 24, 1.5)}</svg>\n',
        encoding="utf-8")
    (STATIC / "favicon.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32">'
        f'<rect width="32" height="32" rx="6" fill="{INK}"/>{mark(4, 4, 24, 2.25)}</svg>\n', encoding="utf-8")
    # apple-touch-icon: full-bleed ink (iOS rounds the corners), drawn at 4x and downsampled for clean edges
    k, size = 4, 180
    im = Image.new("RGB", (size * k, size * k), INK)
    d = ImageDraw.Draw(im)
    x = y = 40 * k
    s = 100 * k
    o, sq, st = s * 0.42, s * 0.58, 6 * k
    d.rectangle([x + o, y + o, x + o + sq - 1, y + o + sq - 1], outline=LIME, width=st)
    d.rectangle([x, y, x + sq - 1, y + sq - 1], fill=LIME)
    im.resize((size, size), Image.LANCZOS).save(STATIC / "apple-touch-icon.png", optimize=True)


if __name__ == "__main__":
    main()
