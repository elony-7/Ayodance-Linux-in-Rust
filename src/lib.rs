#![no_std]
#![feature(lang_items)]

use core::ffi::c_void;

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

#[lang = "eh_personality"]
extern "C" fn rust_eh_personality() {}

pub static mut G_REAL: HMODULE = core::ptr::null_mut();
pub static mut REAL_IS_KBD_DISABLED: Option<extern "cdecl" fn() -> i32> = None;
pub static mut REAL_T3_KBD_DISABLE: Option<extern "cdecl" fn(i32, i32) -> i32> = None;

#[no_mangle]
#[allow(non_snake_case)]
pub extern "cdecl" fn Is_KBD_Disabled() -> i32 {
    match unsafe { REAL_IS_KBD_DISABLED } {
        Some(f) => f(),
        None => 0,
    }
}

#[no_mangle]
#[allow(non_snake_case)]
pub extern "cdecl" fn T3_KBD_Disable(a: i32, b: i32) -> i32 {
    match unsafe { REAL_T3_KBD_DISABLE } {
        Some(f) => f(a, b),
        None => 0,
    }
}

pub fn load_real_module(self_mod: HMODULE) {
    unsafe {
        let mut path = [0u8; 260];
        if GetModuleFileNameA(self_mod, path.as_mut_ptr(), path.len() as DWORD) == 0 {
            return;
        }
        let mut slash = 0usize;
        for i in 0..path.len() {
            if path[i] == b'\\' || path[i] == b'/' {
                slash = i + 1;
            }
            if path[i] == 0 {
                break;
            }
        }
        let name = b"TaskKeyHookWD_real.dll\0";
        let mut i = 0usize;
        while i < name.len() {
            path[slash + i] = name[i];
            i += 1;
        }
        G_REAL = LoadLibraryA(path.as_ptr());
        if G_REAL.is_null() {
            log::log_str("AYODANCE_SHIM  real DLL load failed\n");
            return;
        }
        let a = GetProcAddress(G_REAL, b"?Is_KBD_Disabled@@YAHXZ\0".as_ptr());
        if !a.is_null() {
            REAL_IS_KBD_DISABLED = Some(core::mem::transmute(a));
        }
        let b = GetProcAddress(G_REAL, b"?T3_KBD_Disable@@YAHHH@Z\0".as_ptr());
        if !b.is_null() {
            REAL_T3_KBD_DISABLE = Some(core::mem::transmute(b));
        }
        log::log_str("AYODANCE_SHIM  real DLL loaded\n");
    }
}

#[no_mangle]
pub extern "system" fn DllMain(
    hinst: HMODULE,
    reason: DWORD,
    _reserved: LPVOID,
) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            DisableThreadLibraryCalls(hinst);
            log::log_str("AYODANCE_SHIM  loaded\n");
            AddVectoredExceptionHandler(1, Some(veh::shim_handler));
            hooks::install_all(hinst);
            if log::env_flag(b"AYODANCE_NOHOOK\0") {
                log::log_str("AYODANCE_SHIM  AYODANCE_NOHOOK set, skipping real module\n");
                return TRUE;
            }
            load_real_module(hinst);
            hooks::install_xign_trace_hooks();
        }
    }
    TRUE
}
