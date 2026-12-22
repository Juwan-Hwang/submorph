#!/bin/sh
# Builds the npm package `submorph` (crates/submorph-wasm compiled to
# WebAssembly, plus the JavaScript entry points and types in
# crates/submorph-wasm/npm/) into $NPM_OUT (default: target/npm).
#
# The package version is the submorph crate's version.
# Needs: rustup target wasm32-unknown-unknown, wasm-bindgen-cli matching the
# wasm-bindgen version in Cargo.lock, node. wasm-opt (binaryen) is used when
# found.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
target_dir=${CARGO_TARGET_DIR:-"$root/target"}
out=${NPM_OUT:-"$root/target/npm"}
src="$root/crates/submorph-wasm/npm"

want=$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/version = |"/, ""); print; exit}' "$root/Cargo.lock")
have=$(wasm-bindgen --version | awk '{print $2}')
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen $have is installed but Cargo.lock has $want" >&2
  exit 1
fi
version=$(cargo metadata --manifest-path "$root/Cargo.toml" --no-deps --format-version 1 |
  node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{console.log(JSON.parse(s).packages.find(p=>p.name==="submorph").version)})')

cargo build --manifest-path "$root/Cargo.toml" -p submorph-wasm \
  --target wasm32-unknown-unknown --profile wasm

rm -rf "$out"
mkdir -p "$out/wasm"
wasm-bindgen --target web --no-typescript --out-dir "$out/wasm" \
  "$target_dir/wasm32-unknown-unknown/wasm/submorph_wasm.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
    --enable-mutable-globals --strip-debug --strip-producers \
    -o "$out/wasm/submorph_wasm_bg.wasm.opt" "$out/wasm/submorph_wasm_bg.wasm"
  mv "$out/wasm/submorph_wasm_bg.wasm.opt" "$out/wasm/submorph_wasm_bg.wasm"
else
  echo "wasm-opt not found; skipping -Oz (the module is larger)" >&2
fi

cp "$src/index.js" "$src/node.js" "$src/workerd.js" "$src/core.js" "$src/index.d.ts" \
  "$src/README.md" "$out/"
cp "$root/LICENSE" "$out/"
VERSION="$version" node -e '
  const fs = require("fs");
  const p = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  p.version = process.env.VERSION;
  fs.writeFileSync(process.argv[2], JSON.stringify(p, null, 2) + "\n");
' "$src/package.json" "$out/package.json"

echo "submorph@$version -> $out" >&2
ls -l "$out" "$out/wasm" >&2
