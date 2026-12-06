#!/usr/bin/env python3
"""Writes docs/logo.svg from the same pixels and gradient as the terminal logo (keyanchor/render.py):
python3 scripts/logo-svg.py > docs/logo.svg. The columns build up once, left to right, like in the
terminal. Viewers that ask for reduced motion, or cannot animate, get the finished logo."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from keyanchor.render import _GRADIENT, _PIXELS, _WIDTH  # noqa: E402

SIZE = 8  # one pixel
width, height = _WIDTH * SIZE, len(_PIXELS) * SIZE
stops = "".join('<stop offset="%g" stop-color="#%02x%02x%02x"/>' % (i / (len(_GRADIENT) - 1), *rgb)
                for i, rgb in enumerate(_GRADIENT))
cells = "".join('<rect class="c%d" x="%d" y="%d" width="%d" height="%d"/>' % (x, x * SIZE, y * SIZE, SIZE, SIZE)
                for y, row in enumerate(_PIXELS) for x, pixel in enumerate(row) if pixel == "#")
delays = "".join(".c%d{animation-delay:%.2fs}" % (x, x * 0.04) for x in range(_WIDTH))
style = ("rect{animation:in .25s ease-out backwards}" + delays +
         "@media (prefers-reduced-motion:reduce){rect{animation:none}}@keyframes in{from{opacity:0}}")
print('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
      'aria-label="keyanchor">' % (width, height, width, height))
print('<defs><linearGradient id="g" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="%d" y2="0">%s'
      '</linearGradient></defs>' % (width, stops))
print("<style>%s</style>" % style)
print('<g fill="url(#g)">%s</g>' % cells)
print("</svg>")
