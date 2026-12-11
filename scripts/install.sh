#!/bin/bash
# Prepare a Proton runner for AyoDance: ntdll fix + version.dll shim.
# Nothing inside the game folder is ever touched.
#   Usage: scripts/install.sh <path-to-proton-dir> [path-to-built-version.dll] [--prefix <wine-prefix> ...]
# --prefix syncs the shim into an existing Wine prefix's syswow64
# (repeatable); without it, existing prefixes may keep a stale stock
# version.dll that shadows the runner shim.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROTON=""; DLL=""; PREFIXES=()
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIXES+=("${2:?--prefix needs a path}"); shift 2 ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *) if [ -z "$PROTON" ]; then PROTON="$1";
           elif [ -z "$DLL" ]; then DLL="$1";
           else echo "error: unexpected argument $1" >&2; exit 2; fi
           shift ;;
    esac
done
[ -n "$PROTON" ] || { echo "usage: install.sh <proton-dir> [version.dll] [--prefix <prefix> ...]" >&2; exit 2; }
DLL="${DLL:-$ROOT/build/version.dll}"

[ -d "$PROTON" ] || { echo "error: not a directory: $PROTON" >&2; exit 1; }
[ -f "$DLL" ] || { echo "error: version.dll not found at $DLL (run scripts/build.sh first)" >&2; exit 1; }

ARGS=()
for pfx in "${PREFIXES[@]}"; do ARGS+=(--prefix "$pfx"); done
"$ROOT/scripts/patch-proton.sh" "$PROTON" --dll "$DLL" "${ARGS[@]}"
echo "done. Launch the game through your launcher (runner: $(basename "$PROTON"),"
echo "launch args include PROTON_USE_WINED3D=1 WINEDLLOVERRIDES=version=n), click Start."
