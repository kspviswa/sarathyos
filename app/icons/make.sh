#!/usr/bin/env bash
# Redraws the icon files from their SVG sources. Needs rsvg-convert (librsvg).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
set="$(mktemp -d)/icon.iconset"
mkdir "$set"
for size in 16 32 128 256 512; do
  rsvg-convert -w $size -h $size icon.svg -o "$set/icon_${size}x$size.png"
  rsvg-convert -w $((size * 2)) -h $((size * 2)) icon.svg -o "$set/icon_${size}x$size@2x.png"
done
iconutil -c icns "$set" -o icon.icns
rsvg-convert -w 512 -h 512 icon.svg -o icon.png
for tray in tray-on tray-attention tray-off; do
  rsvg-convert "$tray.svg" -o "$tray.png"
done
