#!/bin/bash
# Prepare a Proton runner for AyoDance: ntdll fix + version.dll shim.
# Nothing inside the game folder is ever touched.
#   Usage: scripts/install.sh <path-to-proton-dir> [path-to-built-version.dll]
set -eu

PROTON="${1:?usage: install.sh <proton-dir> [version.dll]}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DLL="${2:-$ROOT/build/version.dll}"

[ -d "$PROTON" ] || { echo "error: not a directory: $PROTON" >&2; exit 1; }
[ -f "$DLL" ] || { echo "error: version.dll not found at $DLL (run scripts/build.sh first)" >&2; exit 1; }

"$ROOT/scripts/patch-proton.sh" "$PROTON" --dll "$DLL"
echo "done. Launch the game through your launcher (runner: $(basename "$PROTON"),"
echo "launch args include PROTON_USE_WINED3D=1 WINEDLLOVERRIDES=version=n), click Start."
