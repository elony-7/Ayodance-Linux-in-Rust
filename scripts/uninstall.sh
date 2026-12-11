#!/bin/bash
# Undo the runner preparation, and optionally restore a game folder that
# still carries the old TaskKeyHookWD.dll proxy from a previous release.
#
#   Usage:
#     scripts/uninstall.sh <path-to-proton-dir>          # restore runner (ntdll + dwmapi.dll + proton script)
#     scripts/uninstall.sh --restore-game <ayodance-dir> # restore genuine TaskKeyHookWD.dll, drop _real copy
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [ "${1:-}" = "--restore-game" ]; then
    GAME="${2:?usage: uninstall.sh --restore-game <ayodance-dir>}"
    [ -f "$GAME/Audition.exe" ] || { echo "error: $GAME/Audition.exe not found; is this the AyoDance folder?" >&2; exit 1; }
    bak="$GAME/TaskKeyHookWD.before.dll"
    real="$GAME/TaskKeyHookWD_real.dll"
    if [ -f "$bak" ]; then
        cp -f "$bak" "$GAME/TaskKeyHookWD.dll"
        chmod 644 "$GAME/TaskKeyHookWD.dll"
        echo "restored original from TaskKeyHookWD.before.dll"
        if [ -f "$real" ]; then
            rm -f "$real"
            echo "removed TaskKeyHookWD_real.dll"
        fi
    elif [ -f "$real" ]; then
        mv -f "$real" "$GAME/TaskKeyHookWD.dll"
        echo "restored original from TaskKeyHookWD_real.dll"
    else
        echo "error: no backup found (neither TaskKeyHookWD.before.dll nor TaskKeyHookWD_real.dll)." >&2
        echo "The current TaskKeyHookWD.dll was left untouched." >&2
        exit 1
    fi
    echo "game folder restored to its original state."
    exit 0
fi

PROTON="${1:?usage: uninstall.sh <proton-dir> [--prefix <prefix> ...] | --restore-game <ayodance-dir>}"
shift
ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) ARGS+=(--prefix "${2:?--prefix needs a path}"); shift 2 ;;
        *) echo "error: unknown argument $1" >&2; exit 2 ;;
    esac
done
"$ROOT/scripts/patch-proton.sh" "$PROTON" --restore "${ARGS[@]}"
# If the target was the installer's shortcut symlink (proton-ayodance-fix),
# remove it so the runner list is exactly as it was before install.
if [ -L "$PROTON" ]; then
    rm -f "$PROTON"
    echo "removed runner shortcut: $PROTON"
fi
echo "runner restored. (To also clean an old proxy install in the game folder:"
echo "  scripts/uninstall.sh --restore-game <ayodance-dir>)"
