#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Build the dwmapi.dll shim (Rust, i686-pc-windows-gnu, no_std).
# Requires: rustup with nightly toolchain (see rust-toolchain.toml) and
# the MinGW-w64 i686 linker (i686-w64-mingw32-gcc).
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

command -v cargo >/dev/null 2>&1 || {
    echo "error: cargo not found. Install Rust via https://rustup.rs" >&2
    exit 1
}
command -v i686-w64-mingw32-gcc >/dev/null 2>&1 || {
    echo "error: i686-w64-mingw32-gcc not found. Install mingw-w64 (package: mingw-w64 / mingw-w64-gcc)." >&2
    exit 1
}

cargo build --release --target i686-pc-windows-gnu

mkdir -p build
cp -f target/i686-pc-windows-gnu/release/dwmapi.dll build/dwmapi.dll
echo "built build/dwmapi.dll ($(stat -c%s build/dwmapi.dll) bytes)"

# 64-bit forwards-only stub (same .def forwarding to dwmapi_orig): the
# global dwmapi=n override would otherwise break 64-bit processes such
# as umu.exe -> msi.dll, which also need a native dwmapi.dll present.
CXX64="${CXX64:-x86_64-w64-mingw32-gcc}"
command -v "$CXX64" >/dev/null 2>&1 || {
    echo "error: $CXX64 not found (needed for the 64-bit dwmapi.dll stub)." >&2
    exit 1
}
"$CXX64" -O2 -shared -nostartfiles -nodefaultlibs -Wl,--entry,DllMain \
    -o build/dwmapi64.dll shim64/dwmapi64.c shim64/dwmapi.def -lkernel32
echo "built build/dwmapi64.dll ($(stat -c%s build/dwmapi64.dll) bytes)"
