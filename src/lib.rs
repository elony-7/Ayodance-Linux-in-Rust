// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_std]
// The port intentionally mirrors the C++ proxy's global-static state and
// WinAPI naming; silence the resulting style lints (not bugs).
#![allow(
    static_mut_refs,
    dead_code,
    unused_variables,
    unused_mut,
    unused_assignments,
    unused_unsafe,
    unused_comparisons,
    internal_features
)]


pub mod ffi;
pub mod log;
pub mod util;
pub mod veh;
pub mod hooks;
pub mod net;
pub mod xign;
pub mod d3d;

use ffi::*;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// Satisfies libcore's eh_frame personality reference on stable
// (the #[lang = "eh_personality"] route would require nightly).
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

/// This DLL lives in the Proton runner as `dwmapi.dll` (exports forwarded
/// to `dwmapi_orig`), so Wine loads it into many processes. Only the game
/// process should initialize the shim; everything else stays inert.
fn is_game_process() -> bool {
    unsafe {
        let mut buf = [0u8; 260];
        let n = GetModuleFileNameA(core::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as DWORD);
        if n == 0 {
            return false;
        }
        let name = &buf[..(n as usize).min(buf.len())];
        let mut start = 0usize;
        for (i, &b) in name.iter().enumerate() {
            if b == b'\\' || b == b'/' {
                start = i + 1;
            }
        }
        name[start..].eq_ignore_ascii_case(b"Audition.exe")
    }
}

#[no_mangle]
pub extern "system" fn DllMain(
    hinst: HMODULE,
    reason: DWORD,
    _reserved: LPVOID,
) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        if !is_game_process() {
            // Before any of our machinery (logging/VEH/hooks) initializes.
            unsafe {
                OutputDebugStringA(
                    b"AYODANCE_SHIM dwmapi.dll loaded (non-game process, inert)\n\0".as_ptr(),
                );
            }
            return TRUE;
        }
        unsafe {
            DisableThreadLibraryCalls(hinst);
            log::log_str("AYODANCE_SHIM  loaded\n");
            AddVectoredExceptionHandler(1, Some(veh::shim_handler));
            hooks::install_all(hinst);
            if log::env_flag(b"AYODANCE_NOHOOK\0") {
                log::log_str("AYODANCE_SHIM  AYODANCE_NOHOOK set, skipping xign trace hooks\n");
                return TRUE;
            }
            hooks::install_xign_trace_hooks();
        }
    }
    TRUE
}
