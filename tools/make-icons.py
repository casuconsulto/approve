#!/usr/bin/env python3
"""generate approve pwa icons from the page's visual identity.

the favicon is a green horizontal bar crossed by a pink vertical bar
on near-black (#0a0f0a); the icons are that cross, bigger, with the
cyan ghost offset the h1 text-shadow uses. no external assets.
run: python3 tools/make-icons.py  (needs pillow)
"""
from pathlib import Path
from PIL import Image, ImageDraw

BG = (10, 15, 10)        # --bg #0a0f0a
GREEN = (125, 255, 138)  # --green #7dff8a
PINK = (255, 95, 162)    # --pink #ff5fa2
CYAN = (125, 216, 255)   # --cyan #7dd8ff
SS = 4                   # supersample factor


def draw(size, content_frac):
    """cross centered, spanning content_frac of the canvas."""
    n = size * SS
    img = Image.new("RGB", (n, n), BG)
    d = ImageDraw.Draw(img, "RGBA")
    # faint scanlines, same resting texture as the page body
    for y in range(0, n, 3 * SS):
        d.line([(0, y), (n, y)], fill=GREEN + (10,))
    span = n * content_frac
    bar = span * 0.22
    lo, hi = (n - span) / 2, (n + span) / 2
    mid_lo, mid_hi = (n - bar) / 2, (n + bar) / 2
    ghost = bar * 0.35
    # cyan ghost of the vertical bar, offset like the h1 shadow
    d.rectangle([mid_lo + ghost, lo + ghost, mid_hi + ghost, hi + ghost],
                fill=CYAN + (110,))
    # green horizontal, then pink vertical on top (favicon order)
    d.rectangle([lo, mid_lo, hi, mid_hi], fill=GREEN)
    d.rectangle([mid_lo, lo, mid_hi, hi], fill=PINK)
    return img.resize((size, size), Image.LANCZOS)


def main():
    out = Path(__file__).resolve().parent.parent / "icons"
    out.mkdir(exist_ok=True)
    jobs = [
        ("icon-192.png", 192, 0.72),
        ("icon-512.png", 512, 0.72),
        # maskable: content inside the center safe zone, bg full-bleed
        ("icon-maskable-512.png", 512, 0.56),
        ("apple-touch-icon.png", 180, 0.72),
    ]
    for name, size, frac in jobs:
        draw(size, frac).save(out / name)
        print("wrote", out / name)


if __name__ == "__main__":
    main()
