#!/usr/bin/env bash
# Download the Unicode 18.0.0 inputs of gen.py into DIR (default
# target/ucd-18.0.0). gen.py checks their sha256 before it reads them.
# Network is a preparation step, never part of a test.
set -euo pipefail
ver=18.0.0
dir=${1:-target/ucd-$ver}
mkdir -p "$dir"
base=https://www.unicode.org/Public/$ver/ucd
for f in EastAsianWidth.txt extracted/DerivedGeneralCategory.txt emoji/emoji-data.txt; do
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$dir/$(basename "$f")" "$base/$f"
done
echo "$dir"
