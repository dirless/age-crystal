#!/usr/bin/env bash
# Verify that every Age::Secure.zeroize specialization compiles to a volatile
# memset in optimized LLVM IR. Each overload gets its own tiny program so a
# match cannot be satisfied by a different overload. A non-volatile store loop
# is checked as a negative control: the same grep must fail on its IR.
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
fixtures="$root/spec/support/zeroize_ir"
volatile_memset='llvm\.memset\.p0\.i64\(ptr[^)]*i1 true'

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

build_ir() {
  local name=$1
  crystal build --release --emit llvm-ir "$fixtures/$name.cr" -o "$tmp/$name"
}

expect_volatile_memset() {
  local name=$1
  build_ir "$name"
  if ! grep -E -- "$volatile_memset" "$tmp/$name.ll" >/dev/null; then
    echo "error: $name: no volatile memset in emitted LLVM IR" >&2
    exit 1
  fi
  echo "ok: $name emits a volatile memset"
}

expect_no_volatile_memset() {
  local name=$1
  build_ir "$name"
  if grep -E -- "$volatile_memset" "$tmp/$name.ll" >/dev/null; then
    echo "error: $name: unexpected volatile memset in emitted LLVM IR" >&2
    exit 1
  fi
  echo "ok: $name has no volatile memset"
}

expect_volatile_memset bytes
expect_volatile_memset numeric
expect_no_volatile_memset negative_control
