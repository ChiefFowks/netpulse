#!/usr/bin/env python3
"""Convert PPM screenshots to PNG. Usage: python3 tools/ppm2png.py DIR [scale]"""
import sys, glob, os
from PIL import Image
d = sys.argv[1]; s = int(sys.argv[2]) if len(sys.argv) > 2 else 1
for p in sorted(glob.glob(os.path.join(d, "*.ppm"))):
    im = Image.open(p)
    if s > 1: im = im.resize((im.width * s, im.height * s), Image.NEAREST)
    im.save(p[:-4] + ".png")
