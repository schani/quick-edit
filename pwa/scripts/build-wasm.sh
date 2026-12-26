#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/pwa/src/wasm-pkg"

mkdir -p "$OUT"
cd "$ROOT"

# Build using our optimized wasm-release profile (opt-level="s", LTO, stripped).
wasm-pack build crates/quick-edit-wasm \
  --target web \
  --out-dir "$OUT" \
  --out-name quick_edit_wasm \
  --profile wasm-release \
  --no-opt \
  --no-pack

# Remove wasm-pack's auto-generated .gitignore so Vite sees everything cleanly.
rm -f "$OUT/.gitignore"

if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz --strip-debug \
    --enable-bulk-memory \
    --enable-nontrapping-float-to-int \
    --enable-sign-ext \
    --enable-mutable-globals \
    "$OUT/quick_edit_wasm_bg.wasm" \
    -o "$OUT/quick_edit_wasm_bg.wasm.opt"
  mv "$OUT/quick_edit_wasm_bg.wasm.opt" "$OUT/quick_edit_wasm_bg.wasm"
fi

ls -lh "$OUT/quick_edit_wasm_bg.wasm"
