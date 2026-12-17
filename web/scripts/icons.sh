#!/bin/sh
# Renders the submorph mark with ImageMagick draw primitives (no SVG delegate needed).
# $1 output, $2 maskable(0/1)
set -e
S=16  # 32-unit design grid -> 512 px
if [ "$2" = 1 ]; then BG="rectangle 0,0 511,511"; G="translate 102.4,102.4 scale 0.6,0.6"; else BG="roundrectangle 0,0 511,511 112,112"; G="translate 0,0"; fi
magick -size 512x512 xc:none \
  -fill '#1c1b18' -draw "$BG" \
  -draw "affine 1,0,0,1,0,0 $G fill '#f4f1ea' roundrectangle 80,80 240,240 35,35" \
  -draw "$G fill '#e0571f' circle 368,392 368,464" \
  -draw "$G fill none stroke '#e0571f' stroke-width 38 stroke-linecap round stroke-linejoin round path 'M 240,160 L 312,160 A 56,56 0 0,1 368,216 L 368,248'" \
  -draw "$G fill none stroke '#e0571f' stroke-width 38 stroke-linecap round stroke-linejoin round path 'M 320,216 L 368,264 L 416,216'" \
  "$1"
