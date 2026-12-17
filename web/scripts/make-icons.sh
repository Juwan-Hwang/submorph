#!/bin/sh
# Regenerates web/public/icons/*.png. Run from web/.
set -e
d=public/icons
sh scripts/icons.sh /tmp/submorph-icon.png 0
sh scripts/icons.sh /tmp/submorph-mask.png 1
for s in 32 192 512; do magick /tmp/submorph-icon.png -resize ${s}x${s} -strip $d/icon-$s.png; done
magick /tmp/submorph-mask.png -strip $d/maskable-512.png
magick /tmp/submorph-mask.png -resize 180x180 -strip $d/apple-touch-icon.png
