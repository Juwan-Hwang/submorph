#!/bin/sh
# Builds crates/submorph-wasm into web/src/wasm/pkg/ (git-ignored).
# Needs: rustup target wasm32-unknown-unknown, wasm-bindgen-cli matching the
# wasm-bindgen version in Cargo.lock. wasm-opt (binaryen) is used when found.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$here/.." && pwd)
out="$here/src/wasm/pkg"
target_dir=${CARGO_TARGET_DIR:-"$root/target"}

cargo build --manifest-path "$root/Cargo.toml" -p submorph-wasm \
  --target wasm32-unknown-unknown --profile wasm
rm -rf "$out"
wasm-bindgen --target web --no-typescript --out-dir "$out" \
  "$target_dir/wasm32-unknown-unknown/wasm/submorph_wasm.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
    --enable-mutable-globals --strip-debug --strip-producers \
    -o "$out/submorph_wasm_bg.wasm.opt" "$out/submorph_wasm_bg.wasm"
  mv "$out/submorph_wasm_bg.wasm.opt" "$out/submorph_wasm_bg.wasm"
else
  echo "wasm-opt not found; skipping -Oz (the module is larger)" >&2
fi
ls -l "$out"
