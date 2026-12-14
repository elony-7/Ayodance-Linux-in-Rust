<!-- SPDX-License-Identifier: LGPL-2.1-or-later -->
# Changelog

## v0.3.17 — Current Stable

- Default device pin mode is now `reset-unpin` (`AYODANCE_PIN_MODE`):
  pinning stays active until the DirectInput release-path `Unacquire`
  opens the teardown window; device `Release`s then pass through with a
  2000-ref shim cushion (`HELD_FLOOR_N`) so Audition's disconnect/quit
  teardown completes without the device being freed mid-cleanup.
  Window closes on device `Present`, swapchain `Present`, or device
  creation. The periodic “Koneksi terputus.” event is the normal
  server-disconnect shutdown (verified ~49–50 min sessions, zero
  gameplay freezes).
- `PostQuitMessage` is now forwarded via trampoline instead of
  swallowed: manual Alt+F4/Quit exits cleanly via `ExitProcess(0)`
  (verified). If trampoline creation fails the export is left
  unpatched so quits still work natively.
- `InsnLen` decoder extended (33/FF ModRM forms, mod0 disp32/SIB,
  6A/A1/64-prefixed forms) for the variable-length trampolines.
- Script audit: portable `dev-run.sh` defaults (no machine-specific
  paths), verified `patch-proton.sh` install second-run idempotency
  and `--restore` in a sandbox with a space-containing runner path.

## v0.3.16

- DirectInput watcher never calls `Acquire` from the background thread
  (avoids `80070005`); the focus-loss latch is main-thread-only.

## v0.3.15

- Fix DirectInput focus-loss input death: verified reacquire +
  main-thread latch cycle.

## v0.3.14

- Re-license to LGPL-2.1-or-later with SPDX headers.

## v0.3.13

- Soak fixes round 3: FF25/E9-aware trampolines, DestroyWindow
  re-entrancy guard, `FreeLibraryAndExitThread` → `ExitThread`
  replacement, wait bracketing.

## v0.3.12

- Soak fixes: VirtualQuery-based stub guard, heartbeat capture,
  exit IAT hooks, DestroyWindow fallback removal, NETLOG ring.
