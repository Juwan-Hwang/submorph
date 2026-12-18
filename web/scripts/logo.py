#!/usr/bin/env python3
"""Writes docs/images/logo.svg and logo-dark.svg: the mark plus the "submorph"
wordmark with its text converted to outlines, so the files render the same
everywhere (GitHub strips web fonts). Run from web/: python3 scripts/logo.py

"sub" is Nimbus Sans Bold, "morph" is P052 Italic (URW base35 fonts, the
metric clones of Helvetica and Palatino that the site's font stacks fall back to).
"""
from pathlib import Path

from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

FONTS = Path("/usr/share/fonts/opentype/urw-base35")
OUT = Path(__file__).resolve().parents[2] / "docs" / "images"

# Header proportions (mark 20px, gap ~8px, "sub" 22px, "morph" 25px) at 2x.
MARK, GAP = 40, 16
SUB_SIZE, SUB_TRACK = 44, -0.025
MORPH_SIZE, MORPH_TRACK, MORPH_GAP = 50, -0.01, 2


def outline(font_file, text, size, track, x0, baseline):
    font = TTFont(FONTS / font_file)
    gs, cmap, upm = font.getGlyphSet(), font.getBestCmap(), font["head"].unitsPerEm
    s = size / upm
    svg, bounds, x = SVGPathPen(gs), BoundsPen(gs), x0
    for ch in text:
        name = cmap[ord(ch)]
        t = (s, 0, 0, -s, x, baseline)
        gs[name].draw(TransformPen(svg, t))
        gs[name].draw(TransformPen(bounds, t))
        x += gs[name].width * s + track * size
    return svg.getCommands(), x - track * size, bounds.bounds


def build(ink, accent):
    sub_font = TTFont(FONTS / "NimbusSans-Bold.otf")
    cap = sub_font["OS/2"].sCapHeight / sub_font["head"].unitsPerEm * SUB_SIZE
    baseline = round(MARK / 2 + cap / 2, 2)  # centre the capitals on the mark
    sub_d, x, b1 = outline("NimbusSans-Bold.otf", "sub", SUB_SIZE, SUB_TRACK, MARK + GAP, baseline)
    morph_d, x, b2 = outline("P052-Italic.otf", "morph", MORPH_SIZE, MORPH_TRACK, x + MORPH_GAP, baseline)
    top = min(0, b1[1], b2[1])
    bottom = max(MARK, b1[3], b2[3])
    right = max(x, b2[2])
    pad = 2
    vb = f"{-pad} {top - pad:.2f} {right + 2 * pad:.2f} {bottom - top + 2 * pad:.2f}"
    w, h = right + 2 * pad, bottom - top + 2 * pad
    k = MARK / 20
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w:.0f}" height="{h:.0f}" viewBox="{vb}" role="img" aria-label="submorph">'
        f'<path fill="{ink}" d="M0 0h{10.25 * k:g}v{20 * k:g}H0z"/>'  # tucked under the round half
        f'<path fill="{accent}" d="M{10 * k:g} 0a{10 * k:g} {10 * k:g} 0 0 1 0 {20 * k:g}z"/>'
        f'<path fill="{ink}" d="{sub_d}"/>'
        f'<path fill="{accent}" d="{morph_d}"/>'
        "</svg>\n"
    )


def tidy(svg):
    # Two decimals is plenty at this size.
    import re

    return re.sub(r"-?\d+\.\d{3,}", lambda m: f"{float(m.group()):.2f}".rstrip("0").rstrip("."), svg)


OUT.mkdir(parents=True, exist_ok=True)
(OUT / "logo.svg").write_text(tidy(build("#15140f", "#bf3f0b")))
(OUT / "logo-dark.svg").write_text(tidy(build("#ecebe6", "#ff8a5c")))
print("wrote", OUT / "logo.svg", OUT / "logo-dark.svg")
