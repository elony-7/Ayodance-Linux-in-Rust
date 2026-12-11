#!/bin/bash
# Prepare a Proton runner for AyoDance in one place:
#
#   1. ntdll.so Themida fix (the original 5-byte NOP patch, signature
#      verified, one-time ntdll.so.bak backup, idempotent):
#          and eax, 0xFFFFF000  (25 00 F0 FF FF) -> 0F 1F 44 00 00
#      Without it Wine rejects Audition's misaligned
#      NtFreeVirtualMemory(MEM_RELEASE) call and the game exits at startup.
#
#   2. version.dll shim in files/lib/wine/i386-windows/:
#          stock version.dll  -> version.dll.bak (once) + version_orig.dll
#          our built version.dll -> version.dll   (exports forward to
#                                                  version_orig.*)
#      and the runner's `proton` launch script gains a default
#      WINEDLLOVERRIDES "+version=n" entry (proton -> proton.bak, once),
#      so Wine loads the native shim instead of its builtin stub.
#      Our shim is inert in every process except Audition.exe.
#
# Nothing inside the game folder is ever touched by this script.
#
# Usage:
#   scripts/patch-proton.sh <path-to-proton-dir> [--dll <built version.dll>] [--restore] [--ntdll-only]
#   scripts/patch-proton.sh --help
#
# --restore reverts ntdll (from .bak or by reverse-patching), restores
# version.dll from version.dll.bak, removes version_orig.dll, and
# restores the proton script from proton.bak when present.
set -eu

usage() {
    cat <<'EOF'
Usage: scripts/patch-proton.sh <proton-dir> [--dll <path-to-version.dll>] [--restore] [--ntdll-only]

Patches a Proton runner for AyoDance (ntdll Themida fix + version.dll shim).
  <proton-dir>     runner directory (e.g. ~/.local/share/Steam/compatibilitytools.d/Proton-Wineland Latest)
  --dll PATH       built 32-bit version.dll to install (default: repo build/version.dll)
  --dll64 PATH     built 64-bit version.dll stub (default: repo build/version64.dll;
                   required when the runner has an x86_64-windows dir, because
                   the global version=n override also hits 64-bit processes)
  --prefix PATH    existing Wine prefix to sync syswow64 DLLs into (repeatable;
                   without it, Proton's timestamp refresh handles new prefixes,
                   but pre-existing prefixes keep their stale syswow64 copy)
  --restore        revert ntdll.so, version.dll, and the proton script
  --ntdll-only     only apply the ntdll.so patch (patch-proton-ntdll.sh behaviour)
  -h, --help       this text
EOF
}

PROTON=""; MODE="patch"; DLL_SRC=""; DLL64_SRC=""; NTDLL_ONLY=0; PREFIXES=()
while [ $# -gt 0 ]; do
    case "$1" in
        --restore) MODE="--restore"; shift ;;
        --ntdll-only) NTDLL_ONLY=1; shift ;;
        --dll) DLL_SRC="${2:?--dll needs a path}"; shift 2 ;;
        --dll64) DLL64_SRC="${2:?--dll64 needs a path}"; shift 2 ;;
        --prefix) PREFIXES+=("${2:?--prefix needs a path}"); shift 2 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "error: unknown option $1" >&2; usage >&2; exit 2 ;;
        *) [ -z "$PROTON" ] || { echo "error: unexpected argument $1" >&2; exit 2; }
           PROTON="$1"; shift ;;
    esac
done
[ -n "$PROTON" ] || { usage >&2; exit 2; }
[ -d "$PROTON" ] || { echo "error: not a directory: $PROTON" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

SO=""
for cand in \
    "$PROTON/files/lib/wine/i386-unix/ntdll.so" \
    "$PROTON/lib/wine/i386-unix/ntdll.so"; do
    if [ -f "$cand" ]; then SO="$cand"; break; fi
done
[ -n "$SO" ] || { echo "error: i386-unix/ntdll.so not found under $PROTON" >&2; exit 1; }

W32=""
for cand in \
    "$PROTON/files/lib/wine/i386-windows" \
    "$PROTON/lib/wine/i386-windows"; do
    if [ -d "$cand" ]; then W32="$cand"; break; fi
done

W64=""
for cand in \
    "$PROTON/files/lib/wine/x86_64-windows" \
    "$PROTON/lib/wine/x86_64-windows"; do
    if [ -d "$cand" ]; then W64="$cand"; break; fi
done

# Resolve the shim DLL before changing anything (fail fast in patch mode).
if [ "$MODE" != "--restore" ] && [ "$NTDLL_ONLY" != "1" ]; then
    if [ -z "$DLL_SRC" ]; then
        for cand in \
            "${VERSION_DLL:-}" \
            "$SCRIPT_DIR/../build/version.dll" \
            "$PWD/build/version.dll" \
            "$SCRIPT_DIR/../target/i686-pc-windows-gnu/release/version.dll"; do
            [ -n "$cand" ] && [ -f "$cand" ] && { DLL_SRC="$cand"; break; }
        done
    fi
    [ -n "$DLL_SRC" ] && [ -f "$DLL_SRC" ] || {
        echo "error: built version.dll not found (looked in repo build/ and target/)." >&2
        echo "Run scripts/build.sh first, or pass --dll <path-to-version.dll>." >&2
        exit 1
    }
    [ -n "$W32" ] || { echo "error: i386-windows directory not found under $PROTON" >&2; exit 1; }
    if [ -n "$W64" ] && [ -z "$DLL64_SRC" ]; then
        for cand in \
            "${VERSION64_DLL:-}" \
            "$(dirname "$DLL_SRC")/version64.dll" \
            "$SCRIPT_DIR/../build/version64.dll" \
            "$PWD/build/version64.dll"; do
            [ -n "$cand" ] && [ -f "$cand" ] && { DLL64_SRC="$cand"; break; }
        done
    fi
    if [ -n "$W64" ]; then
        [ -n "$DLL64_SRC" ] && [ -f "$DLL64_SRC" ] || {
            echo "error: 64-bit version.dll stub not found (run scripts/build.sh, or pass --dll64)." >&2
            echo "A native 64-bit version.dll is required alongside the 32-bit shim:" >&2
            echo "the global version=n override also affects 64-bit processes (umu.exe -> msi.dll)." >&2
            exit 1
        }
    fi
fi

python3 - "$SO" "$MODE" <<'PYEOF'
import os, shutil, sys

so, mode = sys.argv[1], sys.argv[2]
data = bytearray(open(so, "rb").read())

# 21-byte window: 8 context bytes + 5-byte site + 8 context bytes.
STOCK  = bytes.fromhex("FFFFFF89F083EC08" "2500F0FFFF" "89851CFFFFFF8D85")
PATCHD = bytes.fromhex("FFFFFF89F083EC08" "0F1F440000" "89851CFFFFFF8D85")
SITE_OFF_IN_SIG = 8

def find_all(blob, sig):
    out, i = [], 0
    while True:
        j = blob.find(sig, i)
        if j < 0: return out
        out.append(j); i = j + 1

stock_hits  = find_all(data, STOCK)
patched_hits = find_all(data, PATCHD)

if mode == "--restore":
    bak = so + ".bak"
    if os.path.exists(bak):
        shutil.copyfile(bak, so)
        print("restored from backup:", bak)
        sys.exit(0)
    if len(patched_hits) == 1:
        j = patched_hits[0] + SITE_OFF_IN_SIG
        data[j:j+5] = STOCK[SITE_OFF_IN_SIG:SITE_OFF_IN_SIG+5]
        open(so, "wb").write(data)
        print("reverse-patched (no backup found)")
        sys.exit(0)
    print("error: no backup and no patched signature found; nothing to restore", file=sys.stderr)
    sys.exit(1)

if len(patched_hits) == 1 and len(stock_hits) == 0:
    print("already patched:", so)
    sys.exit(0)
if len(stock_hits) != 1:
    print(f"error: expected exactly 1 stock signature, found {len(stock_hits)}.", file=sys.stderr)
    print("This Proton build may differ; refusing to patch.", file=sys.stderr)
    sys.exit(1)

bak = so + ".bak"
if not os.path.exists(bak):
    shutil.copyfile(so, bak)
    print("backup written:", bak)
else:
    print("backup already exists, keeping it:", bak)

os.chmod(so, 0o644)
j = stock_hits[0] + SITE_OFF_IN_SIG
data[j:j+5] = PATCHD[SITE_OFF_IN_SIG:SITE_OFF_IN_SIG+5]
open(so, "wb").write(data)
print("patched site at file offset", j, "in", so)
PYEOF

if [ "$MODE" = "--restore" ]; then
    for dir in "$W32" "$W64"; do
        [ -n "$dir" ] && [ -f "$dir/version.dll.bak" ] || continue
        cp -p "$dir/version.dll.bak" "$dir/version.dll"
        echo "restored $dir/version.dll from backup"
        rm -f "$dir/version_orig.dll"
        echo "removed $dir/version_orig.dll"
    done
    if [ -f "$PROTON/proton.bak" ]; then
        cp -p "$PROTON/proton.bak" "$PROTON/proton"
        chmod +x "$PROTON/proton"
        echo "restored proton script from proton.bak"
    fi
    for pfx in "${PREFIXES[@]}"; do
        for sub in syswow64 system32; do
            sw="$pfx/drive_c/windows/$sub"
            [ -d "$sw" ] || continue
            if [ -f "$sw/version.dll.bak" ]; then
                [ -L "$sw/version.dll" ] && rm -f "$sw/version.dll"
                cp -fp "$sw/version.dll.bak" "$sw/version.dll"
                echo "restored $sw/version.dll from backup"
            fi
            rm -f "$sw/version_orig.dll"
        done
        echo "cleaned prefix $pfx"
    done
    [ -f "$PROTON/version" ] && touch "$PROTON/version"
    exit 0
fi

[ "$NTDLL_ONLY" = "1" ] && exit 0

# --- version.dll shim (both architectures) ----------------------------------
install_shim_into() { # windir srcdll
    local dir="$1" src="$2"
    [ -n "$dir" ] && [ -d "$dir" ] || return 0
    if [ ! -f "$dir/version.dll.bak" ]; then
        [ -f "$dir/version.dll" ] || { echo "error: stock version.dll not found in $dir" >&2; exit 1; }
        cp -p "$dir/version.dll" "$dir/version.dll.bak"
        echo "backup written: $dir/version.dll.bak"
    else
        echo "backup already exists, keeping it: $dir/version.dll.bak"
    fi
    cp -fp "$dir/version.dll.bak" "$dir/version_orig.dll"
    cp -fp "$src" "$dir/version.dll"
    echo "installed version.dll shim (forwards to version_orig.dll): $dir/version.dll"
}
install_shim_into "$W32" "$DLL_SRC"
[ -n "$W64" ] && install_shim_into "$W64" "$DLL64_SRC"

# --- runner version bump: forces Proton to refresh existing prefixes ------
if [ -f "$PROTON/version" ]; then
    touch "$PROTON/version"
    echo "touched runner version file (existing prefixes will refresh on next launch)"
fi

# --- existing-prefix sync: stale syswow64/system32 copies shadow the shim ---
sync_prefix_arch() { # prefix subdir runner_windir srcdll
    local pfx="$1" sub="$2" windir="$3" src="$4" sw
    [ -n "$windir" ] && [ -n "$src" ] || return 0
    sw="$pfx/drive_c/windows/$sub"
    [ -d "$sw" ] || { echo "prefix $pfx: no $sub dir, skipping"; return 0; }
    if [ -f "$sw/version.dll" ] && [ ! -f "$sw/version.dll.bak" ] \
       && ! cmp -s "$sw/version.dll" "$src" 2>/dev/null; then
        cp -p "$sw/version.dll" "$sw/version.dll.bak"
        echo "backup written: $sw/version.dll.bak"
    fi
    # syswow64/system32 entries are often symlinks into another runner:
    # unlink first so copies land in this prefix, not through the link.
    [ -L "$sw/version.dll" ] && rm -f "$sw/version.dll"
    cp -fp "$src" "$sw/version.dll"
    [ -L "$sw/version_orig.dll" ] && rm -f "$sw/version_orig.dll"
    cp -fp "$windir/version.dll.bak" "$sw/version_orig.dll"
    echo "synced prefix $pfx ($sub/version.dll + version_orig.dll)"
}
for pfx in "${PREFIXES[@]}"; do
    sync_prefix_arch "$pfx" syswow64 "$W32" "$DLL_SRC"
    sync_prefix_arch "$pfx" system32 "$W64" "$DLL64_SRC"
done

# --- proton launch script: default WINEDLLOVERRIDES += version=n ----------
PROTON_SCRIPT="$PROTON/proton"
if [ -f "$PROTON_SCRIPT" ]; then
    python3 - "$PROTON_SCRIPT" <<'PYEOF'
import os, shutil, sys

pf = sys.argv[1]
text = open(pf).read()
if '"version=n"' in text:
    print("proton script already defaults version=n")
    sys.exit(0)
lines = text.splitlines(True)
anchor = None
for i, l in enumerate(lines):
    if 'append_to_env_str(self.env, "WINEDLLOVERRIDES", "wsock32=n,b"' in l:
        anchor = i
        break
if anchor is None:
    print("warning: WINEDLLOVERRIDES anchor not found in proton script; skipped injection (set WINEDLLOVERRIDES=version=n in your launcher instead)", file=sys.stderr)
    sys.exit(0)
ins = anchor + 1
while ins < len(lines) and lines[ins].strip() != "":
    ins += 1
if ins < len(lines) and lines[ins].strip() == "":
    ins += 1
bak = pf + ".bak"
if not os.path.exists(bak):
    shutil.copyfile(pf, bak)
    os.chmod(bak, 0o755)  # copyfile drops the execute bit; proton must stay executable
    print("backup written:", bak)
lines.insert(ins, '        append_to_env_str(self.env, "WINEDLLOVERRIDES", "version=n", ";")\n')
open(pf, "w").write("".join(lines))
os.chmod(pf, 0o755)
print("injected version=n default into proton script")
PYEOF
fi
