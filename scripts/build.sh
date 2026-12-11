#!/bin/bash
# Build the TaskKeyHookWD.dll proxy (Rust, i686-pc-windows-gnu, no_std).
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
cp -f target/i686-pc-windows-gnu/release/TaskKeyHookWD.dll build/TaskKeyHookWD.dll
echo "built build/TaskKeyHookWD.dll ($(stat -c%s build/TaskKeyHookWD.dll) bytes)"
