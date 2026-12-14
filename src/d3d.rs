// SPDX-License-Identifier: LGPL-2.1-or-later
//! D3D9 layer: Direct3DCreate9/CreateDevice capture (opt-in unwrap),
//! D3DX texture hooks, device/stateblock lifecycle hooks + watcher poller,
//! device-decref swallow, fixed-function light stubs, and the
//! wined3d_buffer_get_parent guard. Port of the C++ d3d sections.

use crate::ffi::*;
use crate::hooks::return_address;
use crate::log::*;
use crate::util::*;
use core::ffi::c_void;

// ---------------------------------------------------------- pDevice unwrap --
#[export_name = "g_real_device"]
pub static mut G_REAL_DEVICE: u32 = 0;
#[export_name = "g_orig_create_device"]
pub static mut G_ORIG_CREATE_DEVICE: u32 = 0;
#[export_name = "g_cd_ppdev"]
pub static mut G_CD_PPDEV: u32 = 0;

core::arch::global_asm!(
    ".text",
    ".globl _CreateDeviceThunk",
    "_CreateDeviceThunk:",
    "    movl 28(%esp), %eax",
    "    movl %eax, _g_cd_ppdev",
    "    movl _g_orig_create_device, %eax",
    "    call *%eax",
    "    pushl %eax",
    "    movl _g_cd_ppdev, %ecx",
    "    movl (%ecx), %eax",
    "    testl %eax, %eax",
    "    je 1f",
    "    movl %eax, _g_real_device",
    "    pushl %eax",
    "    call _OnDeviceCreatedC",
    "    addl $4, %esp",
    "1:",
    "    popl %eax",
    "    ret",
    options(att_syntax),
);

extern "C" {
    fn CreateDeviceThunk();
}

type PfnDirect3DCreate9 = Option<extern "system" fn(u32) -> *mut c_void>;
static mut G_REAL_DIRECT3DCREATE9: PfnDirect3DCreate9 = None;
static mut G_D3D9_HANDLE: HMODULE = core::ptr::null_mut();
static mut G_UNWRAP_LOGGED: u32 = 0;

pub fn vtable_in_d3d9(obj: *mut c_void) -> bool {
    unsafe {
        if obj.is_null() || IsBadReadPtr(obj, 4) != FALSE {
            return false;
        }
        let vt = *(obj as *const *const c_void);
        if vt.is_null() || IsBadReadPtr(vt, 4) != FALSE {
            return false;
        }
        if G_D3D9_HANDLE.is_null() {
            G_D3D9_HANDLE = GetModuleHandleA(b"d3d9.dll\0".as_ptr());
        }
        if G_D3D9_HANDLE.is_null() {
            return false;
        }
        let mut md: HMODULE = core::ptr::null_mut();
        GetModuleHandleExA(4, vt as *const u8, &mut md) != FALSE && md == G_D3D9_HANDLE
    }
}

fn unwrap_device(pdev: *mut c_void, what: &str) -> *mut c_void {
    unsafe {
        static mut GENUINE_LOGGED: u32 = 0;
        if pdev.is_null() {
            return pdev;
        }
        let genuine = vtable_in_d3d9(pdev);
        if (!genuine && G_UNWRAP_LOGGED < 40) || (genuine && GENUINE_LOGGED < 2) {
            if genuine {
                GENUINE_LOGGED += 1;
            } else {
                G_UNWRAP_LOGGED += 1;
            }
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  d3dx ");
            put_str(&mut line, &mut p, what);
            put_str(&mut line, &mut p, if genuine { " pDevice(genuine)=" } else { " pDevice(WRAPPER?)=" });
            put_hex(&mut line, &mut p, pdev as u32);
            put_str(&mut line, &mut p, " g_real=");
            put_hex(&mut line, &mut p, G_REAL_DEVICE);
            emit(&line, p);
            log_bytes("pdev-bytes", pdev as u32, 32);
        }
        if genuine {
            return pdev;
        }
        let offs: [u32; 11] = [0, 4, 8, 0xC, 0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28];
        let mut cand: *mut c_void = core::ptr::null_mut();
        for &off in offs.iter() {
            let c = *((pdev as *const u8).add(off as usize) as *const usize) as *mut c_void;
            if !c.is_null() && vtable_in_d3d9(c) {
                let mut line = [0u8; 192];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  unwrap found real@[+");
                put_hex(&mut line, &mut p, off);
                put_str(&mut line, &mut p, "]=");
                put_hex(&mut line, &mut p, c as u32);
                emit(&line, p);
                cand = c;
                break;
            }
        }
        if cand.is_null() && G_REAL_DEVICE != 0 {
            cand = G_REAL_DEVICE as *mut c_void;
        }
        if cand.is_null() {
            return pdev;
        }
        if env_flag(b"AYODANCE_UNWRAP_SUB\0") {
            log_str("AYODANCE_SHIM  pDevice substituted\n");
            return cand;
        }
        log_str("AYODANCE_SHIM  pDevice would substitute (log-only)\n");
        pdev
    }
}

extern "system" fn hook_direct3d_create9(sdk: u32) -> *mut c_void {
    unsafe {
        let r = G_REAL_DIRECT3DCREATE9.unwrap()(sdk);
        if !env_flag(b"AYODANCE_UNWRAP_CD\0") {
            return r; // vtable patch broke device creation; scan-only for now
        }
        if !r.is_null() {
            let vtbl = *(r as *const *mut usize);
            if IsBadReadPtr(vtbl as *const c_void, 17 * 4) == FALSE {
                if vtbl.add(16).read() == CreateDeviceThunk as *const () as usize {
                    log_str("AYODANCE_SHIM  CreateDevice vtable already hooked (orig kept)\n");
                } else {
                    let d3d9m = GetModuleHandleA(b"d3d9.dll\0".as_ptr());
                    let mut md: HMODULE = core::ptr::null_mut();
                    let in_d3d9 = !d3d9m.is_null()
                        && GetModuleHandleExA(4, *vtbl.add(16) as *const u8, &mut md) != FALSE
                        && md == d3d9m;
                    if !in_d3d9 {
                        let mut line = [0u8; 192];
                        let mut p = 0usize;
                        put_str(&mut line, &mut p, "AYODANCE_SHIM  CreateDevice vtable[16] not in d3d9 (");
                        put_hex(&mut line, &mut p, *vtbl.add(16) as u32);
                        put_str(&mut line, &mut p, "); hook skipped\n");
                        log_raw(&line[..p]);
                    } else {
                        if G_ORIG_CREATE_DEVICE == 0 {
                            G_ORIG_CREATE_DEVICE = *vtbl.add(16) as u32;
                        }
                        if G_ORIG_CREATE_DEVICE != CreateDeviceThunk as *const () as usize as u32 {
                            let mut old: DWORD = 0;
                            VirtualProtect(vtbl.add(16) as *mut c_void, 4, PAGE_READWRITE, &mut old);
                            *vtbl.add(16) = CreateDeviceThunk as *const () as usize;
                            VirtualProtect(vtbl.add(16) as *mut c_void, 4, old, &mut old);
                            FlushInstructionCache(GetCurrentProcess(), vtbl.add(16) as *const c_void, 4);
                            log_str("AYODANCE_SHIM  CreateDevice vtable hook installed\n");
                        }
                    }
                }
            }
        }
        r
    }
}

// ------------------------------------------------------------- D3DX hooks --
type PfnTex3 = Option<extern "system" fn(*mut c_void, *const c_void, *mut *mut c_void) -> i32>;
type PfnTex4 =
    Option<extern "system" fn(*mut c_void, *const c_void, u32, *mut *mut c_void) -> i32>;
type PfnTex14 = Option<
    extern "system" fn(
        *mut c_void,
        *const c_void,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32,
>;
type PfnTex15 = Option<
    extern "system" fn(
        *mut c_void,
        *const c_void,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32,
>;
type PfnTex8b = Option<
    extern "system" fn(*mut c_void, u32, u32, u32, u32, u32, u32, *mut *mut c_void) -> i32,
>;

static mut G_REAL_TEX_FILE_A: PfnTex3 = None;
static mut G_REAL_TEX_FILE_W: PfnTex3 = None;
static mut G_REAL_TEX_MEM: PfnTex4 = None;
static mut G_REAL_TEX_FILE_EX_A: PfnTex14 = None;
static mut G_REAL_TEX_FILE_EX_W: PfnTex14 = None;
static mut G_REAL_TEX_MEM_EX: PfnTex15 = None;
static mut G_REAL_TEX_CREATE: PfnTex8b = None;

extern "system" fn hook_tex_file_a(dev: *mut c_void, src: *const c_void, out: *mut *mut c_void) -> i32 {
    unsafe { G_REAL_TEX_FILE_A.unwrap()(unwrap_device(dev, "CreateTextureFromFileA"), src, out) }
}
extern "system" fn hook_tex_file_w(dev: *mut c_void, src: *const c_void, out: *mut *mut c_void) -> i32 {
    unsafe { G_REAL_TEX_FILE_W.unwrap()(unwrap_device(dev, "CreateTextureFromFileW"), src, out) }
}
extern "system" fn hook_tex_mem(dev: *mut c_void, data: *const c_void, size: u32, out: *mut *mut c_void) -> i32 {
    unsafe { G_REAL_TEX_MEM.unwrap()(unwrap_device(dev, "CreateTextureFromFileInMemory"), data, size, out) }
}
#[allow(clippy::too_many_arguments)]
extern "system" fn hook_tex_file_ex_a(
    dev: *mut c_void,
    src: *const c_void,
    a1: u32,
    a2: u32,
    a3: u32,
    a4: u32,
    a5: u32,
    a6: u32,
    a7: u32,
    a8: u32,
    a9: u32,
    a10: *mut c_void,
    a11: *mut c_void,
    out: *mut *mut c_void,
) -> i32 {
    unsafe {
        G_REAL_TEX_FILE_EX_A.unwrap()(
            unwrap_device(dev, "CreateTextureFromFileExA"), src, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, out,
        )
    }
}
#[allow(clippy::too_many_arguments)]
extern "system" fn hook_tex_file_ex_w(
    dev: *mut c_void,
    src: *const c_void,
    a1: u32,
    a2: u32,
    a3: u32,
    a4: u32,
    a5: u32,
    a6: u32,
    a7: u32,
    a8: u32,
    a9: u32,
    a10: *mut c_void,
    a11: *mut c_void,
    out: *mut *mut c_void,
) -> i32 {
    unsafe {
        G_REAL_TEX_FILE_EX_W.unwrap()(
            unwrap_device(dev, "CreateTextureFromFileExW"), src, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, out,
        )
    }
}
#[allow(clippy::too_many_arguments)]
extern "system" fn hook_tex_mem_ex(
    dev: *mut c_void,
    data: *const c_void,
    size: u32,
    a1: u32,
    a2: u32,
    a3: u32,
    a4: u32,
    a5: u32,
    a6: u32,
    a7: u32,
    a8: u32,
    a9: u32,
    a10: *mut c_void,
    a11: *mut c_void,
    out: *mut *mut c_void,
) -> i32 {
    unsafe {
        G_REAL_TEX_MEM_EX.unwrap()(
            unwrap_device(dev, "CreateTextureFromFileInMemoryEx"),
            data, size, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, out,
        )
    }
}
extern "system" fn hook_tex_create(
    dev: *mut c_void,
    w: u32,
    h: u32,
    levels: u32,
    usage: u32,
    fmt: u32,
    pool: u32,
    out: *mut *mut c_void,
) -> i32 {
    unsafe { G_REAL_TEX_CREATE.unwrap()(unwrap_device(dev, "CreateTexture"), w, h, levels, usage, fmt, pool, out) }
}

pub fn install_d3dx_unwrap() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        if !env_flag(b"AYODANCE_UNWRAP\0") {
            return;
        }
        let mut d3d9m = GetModuleHandleA(b"d3d9.dll\0".as_ptr());
        if d3d9m.is_null() {
            d3d9m = LoadLibraryA(b"d3d9.dll\0".as_ptr());
        }
        if !d3d9m.is_null() {
            G_D3D9_HANDLE = d3d9m;
            let t = make_trampoline_var(GetProcAddress(d3d9m, b"Direct3DCreate9\0".as_ptr()));
            if !t.is_null() {
                G_REAL_DIRECT3DCREATE9 = Some(core::mem::transmute(t));
                patch_export(d3d9m, b"Direct3DCreate9\0", hook_direct3d_create9 as *const () as usize as *const c_void);
            }
        }
        let mut dx = GetModuleHandleA(b"d3dx9_43.dll\0".as_ptr());
        if dx.is_null() {
            dx = LoadLibraryA(b"d3dx9_43.dll\0".as_ptr());
        }
        if dx.is_null() {
            log_str("AYODANCE_SHIM  d3dx9_43 unavailable for unwrap hooks\n");
            return;
        }
        macro_rules! hook1 {
            ($name:literal, $slot:expr, $hook:expr) => {{
                let t = make_trampoline_var(GetProcAddress(dx, $name.as_ptr()));
                if !t.is_null() {
                    $slot = Some(core::mem::transmute(t));
                    patch_export(dx, $name, $hook as usize as *const c_void);
                }
            }};
        }
        hook1!(b"D3DXCreateTextureFromFileA\0", G_REAL_TEX_FILE_A, hook_tex_file_a as *const ());
        hook1!(b"D3DXCreateTextureFromFileW\0", G_REAL_TEX_FILE_W, hook_tex_file_w as *const ());
        hook1!(b"D3DXCreateTextureFromFileInMemory\0", G_REAL_TEX_MEM, hook_tex_mem as *const ());
        hook1!(b"D3DXCreateTextureFromFileExA\0", G_REAL_TEX_FILE_EX_A, hook_tex_file_ex_a as *const ());
        hook1!(b"D3DXCreateTextureFromFileExW\0", G_REAL_TEX_FILE_EX_W, hook_tex_file_ex_w as *const ());
        hook1!(b"D3DXCreateTextureFromFileInMemoryEx\0", G_REAL_TEX_MEM_EX, hook_tex_mem_ex as *const ());
        hook1!(b"D3DXCreateTexture\0", G_REAL_TEX_CREATE, hook_tex_create as *const ());
        let mut line = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  d3dx unwrap hooks: FA=");
        put_hex(&mut line, &mut p, G_REAL_TEX_FILE_A.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " FW=");
        put_hex(&mut line, &mut p, G_REAL_TEX_FILE_W.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " MEM=");
        put_hex(&mut line, &mut p, G_REAL_TEX_MEM.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " EXA=");
        put_hex(&mut line, &mut p, G_REAL_TEX_FILE_EX_A.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " EXW=");
        put_hex(&mut line, &mut p, G_REAL_TEX_FILE_EX_W.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " MEMEX=");
        put_hex(&mut line, &mut p, G_REAL_TEX_MEM_EX.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " C=");
        put_hex(&mut line, &mut p, G_REAL_TEX_CREATE.map(|f| f as usize as u32).unwrap_or(0));
        emit(&line, p);
        log_ptr_module("iat-d4b538", *(0x00D4_B538 as *const u32));
    }
}

// ------------------------------------------------------------ TRACE_D3D ----
#[repr(C)]
#[derive(Clone, Copy)]
struct DevTrack {
    ptr: usize,
    first_t: DWORD,
    last_release_t: DWORD,
    last_ref: LONG,
    resets: u32,
    released: bool,
}
static mut G_DEVS: [DevTrack; 16] = [DevTrack {
    ptr: 0,
    first_t: 0,
    last_release_t: 0,
    last_ref: -1,
    resets: 0,
    released: false,
}; 16];
static mut G_DEV_COUNT: usize = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct SbTrack {
    ptr: usize,
    parent: usize,
    created_t: DWORD,
    invalidated: bool,
    released: bool,
}
static mut G_SBS: [SbTrack; 64] = [SbTrack {
    ptr: 0,
    parent: 0,
    created_t: 0,
    invalidated: false,
    released: false,
}; 64];
static mut G_SB_COUNT: usize = 0;
static mut G_TRACE_T0: DWORD = 0;
static mut G_TRACE_LOGGED: u32 = 0;
static mut G_PATCHED_DEV_VTBL: *mut c_void = core::ptr::null_mut();
static mut G_PATCHED_SB_VTBL: *mut c_void = core::ptr::null_mut();

type PfnDevRel = Option<extern "system" fn(*mut c_void) -> u32>;
type PfnDevReset = Option<extern "system" fn(*mut c_void, *mut c_void) -> i32>;
type PfnDevLight = Option<extern "system" fn(*mut c_void, u32, i32) -> i32>;
type PfnDevCreateSb = Option<extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32>;
type PfnDevBeginSb = Option<extern "system" fn(*mut c_void) -> i32>;
type PfnDevEndSb = Option<extern "system" fn(*mut c_void, *mut *mut c_void) -> i32>;
type PfnSbApply = Option<extern "system" fn(*mut c_void) -> i32>;
type PfnDevSetStream =
    Option<extern "system" fn(*mut c_void, u32, *mut c_void, u32, u32) -> i32>;
type PfnDevSetIndices = Option<extern "system" fn(*mut c_void, *mut c_void) -> i32>;

static mut G_O_DEV_RELEASE: PfnDevRel = None;
type PfnDevPresent = Option<
    extern "system" fn(
        *mut c_void,
        *const c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
    ) -> i32,
>;
static mut G_O_DEV_PRESENT: PfnDevPresent = None;
// IDirect3DSwapChain9::Present is also slot 3 with the same
// signature; soak #25 showed device Present may never be called
// (TRACE installer never triggered, window never closed), so
// the swapchain is hooked as an alternative close/install path.
type PfnSwapPresent = PfnDevPresent;
static mut G_O_SWAP_PRESENT: PfnSwapPresent = None;
static mut G_PATCHED_SWAP_VTBL: *mut c_void = core::ptr::null_mut();
static mut G_O_DEV_RESET: PfnDevReset = None;
static mut G_O_DEV_LIGHT: PfnDevLight = None;
static mut G_O_DEV_CSB: PfnDevCreateSb = None;
static mut G_O_DEV_BSB: PfnDevBeginSb = None;
static mut G_O_DEV_ESB: PfnDevEndSb = None;
static mut G_O_DEV_SETSTREAM: PfnDevSetStream = None;
static mut G_O_DEV_SETINDICES: PfnDevSetIndices = None;
static mut G_O_SB_RELEASE: PfnDevRel = None;
static mut G_O_SB_APPLY: PfnSbApply = None;

pub fn trace_enabled() -> bool {
    static mut ON: i32 = -1;
    unsafe {
        if ON < 0 {
            ON = if env_flag(b"AYODANCE_TRACE_D3D\0") { 1 } else { 0 };
        }
        ON != 0
    }
}

pub fn trace_now() -> DWORD {
    unsafe {
        if G_TRACE_T0 == 0 {
            G_TRACE_T0 = GetTickCount();
        }
        GetTickCount().wrapping_sub(G_TRACE_T0)
    }
}

fn trace_log(what: &str, self_: *mut c_void, a1: u32, a2: u32, res: u32, caller: u32) {
    unsafe {
        if !trace_enabled() {
            return;
        }
        if G_TRACE_LOGGED >= 600 {
            return;
        }
        G_TRACE_LOGGED += 1;
        let mut line = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  trace ");
        put_str(&mut line, &mut p, what);
        put_str(&mut line, &mut p, " this=");
        put_hex(&mut line, &mut p, self_ as u32);
        put_str(&mut line, &mut p, " a1=");
        put_hex(&mut line, &mut p, a1);
        put_str(&mut line, &mut p, " a2=");
        put_hex(&mut line, &mut p, a2);
        put_str(&mut line, &mut p, " res=");
        put_hex(&mut line, &mut p, res);
        put_str(&mut line, &mut p, " caller=");
        put_hex(&mut line, &mut p, caller);
        emit(&line, p);
    }
}

fn find_dev(ptr: *mut c_void, create: bool) -> Option<usize> {
    unsafe {
        for i in 0..G_DEV_COUNT {
            if G_DEVS[i].ptr == ptr as usize {
                return Some(i);
            }
        }
        if !create || G_DEV_COUNT >= 16 {
            return None;
        }
        let i = G_DEV_COUNT;
        G_DEVS[i] = DevTrack {
            ptr: ptr as usize,
            first_t: trace_now(),
            last_release_t: 0,
            last_ref: -1,
            resets: 0,
            released: false,
        };
        G_DEV_COUNT += 1;
        Some(i)
    }
}

fn class_of_device(ptr: *mut c_void) -> &'static str {
    unsafe {
        let mut found: Option<usize> = None;
        let mut latest: Option<usize> = None;
        for i in 0..G_DEV_COUNT {
            if G_DEVS[i].ptr == ptr as usize {
                found = Some(i);
            }
            if !G_DEVS[i].released
                && (latest.is_none() || G_DEVS[i].first_t >= G_DEVS[latest.unwrap()].first_t)
            {
                latest = Some(i);
            }
        }
        match found {
            None => "unknown",
            Some(f) if G_DEVS[f].released => "RELEASED",
            Some(f) if Some(f) != latest => "STALE",
            Some(f) if G_DEVS[f].resets > 0 => "CURRENT(post-reset)",
            _ => "CURRENT",
        }
    }
}

/// AYODANCE_PIN_MODE: reset-unpin (default in this build) | full |
/// login-only | off. reset-unpin is event-driven (no timers):
/// pinning stays active until the DirectInput release-path
/// Unacquire pair opens the unpin window (see hooks.rs), during
/// which hook_dev_release passes Release straight through so
/// Audition's own Release can complete the reset; the window
/// closes on the next CreateDevice/Present. A large floor of
/// held shim AddRefs (N=2000, soak #24) is held for the window
/// duration so the device refcount never reaches 0 mid-reset:
/// soak #22 proved naive unpinning frees the device under the
/// reset tail, and soak #23 proved a single held ref (floor 2)
/// is exhausted same-ms by wined3d-internal destruction
/// releases (2->1->0). At close the held refs are released via
/// direct original Release calls, stopping as soon as a release
/// returns <= 1 so a reused device can never be dropped 1->0.
pub static mut UNPIN_WINDOW_ACTIVE: bool = false;
static mut PIN_T0: u32 = 0;
static mut HELD_DEV: usize = 0;
static mut HELD_TAKEN: bool = false;
static mut HELD_COUNT: u32 = 0;
const HELD_FLOOR_N: u32 = 2000;

pub fn pin_mode() -> i32 {
    static mut MODE: i32 = -1;
    unsafe {
        if MODE < 0 {
            PIN_T0 = GetTickCount();
            let mut modebuf = [0u8; 16];
            let n = GetEnvironmentVariableA(
                b"AYODANCE_PIN_MODE\0".as_ptr(),
                modebuf.as_mut_ptr(),
                modebuf.len() as u32,
            );
            MODE = if n >= 3 && &modebuf[..3] == b"off" {
                0
            } else if n >= 10 && &modebuf[..10] == b"login-only" {
                2
            } else if n >= 11 && &modebuf[..11] == b"reset-unpin" {
                3
            } else if n >= 4 && &modebuf[..4] == b"full" {
                1
            } else if !env_default_on(b"AYODANCE_PINDEVICE\0", b"AYODANCE_NO_PINDEVICE\0") {
                0
            } else {
                3
            };
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  device pin mode=");
            put_hex(&mut line, &mut p, MODE as u32);
            put_str(&mut line, &mut p, " (0=off 1=full 2=login-only 3=reset-unpin)\n");
            log_raw(&line[..p]);
        }
        MODE
    }
}

/// Open the unpin window (called from hook_di_unacquire on
/// release-path callers): take HELD_FLOOR_N held shim refs on
/// the active device ([0x3C33CF0]) as a floor for the window.
/// Soak #23 showed wined3d-internal destruction releases burn
/// through a floor of 2 same-ms (2->1->0); 2000 legitimate
/// decrements in-window would be needed to exhaust this floor.
pub fn reset_unpin_open(caller: u32) {
    unsafe {
        if UNPIN_WINDOW_ACTIVE {
            return;
        }
        // Soak #30: window OPEN is guaranteed to run on the game
        // thread after unpacking and before the reset callees; arm the
        // tail trace here even if every earlier trigger missed.
        // Soak #31: 0x039584DB is unpacked runtime text that may not
        // be mapped at startup install time; retry it here.
        // Soak #33 revised: snapshot the epilogue strings/IATs at
        // window open, before the reset tail consumes them.
        UNPIN_WINDOW_ACTIVE = true;
        let dev = *(0x03C3_3CF0 as *const usize);
        let mut held_ref = 0u32;
        if dev != 0 && IsBadReadPtr(dev as *const c_void, 4) == FALSE {
            let vt = *(dev as *const *const usize);
            if !vt.is_null()
                && IsBadReadPtr(vt as *const c_void, 8) == FALSE
                && *vt.add(1) != 0
            {
                let addref: extern "system" fn(*mut c_void) -> u32 =
                    core::mem::transmute(*vt.add(1));
                for _ in 0..HELD_FLOOR_N {
                    held_ref = addref(dev as *mut c_void);
                    HELD_COUNT += 1;
                    if held_ref == 0 {
                        break;
                    }
                }
                HELD_DEV = dev;
                HELD_TAKEN = HELD_COUNT != 0;
            }
        }
        let mut line = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  DI reset-unpin window OPEN caller=");
        put_hex(&mut line, &mut p, caller);
        put_str(&mut line, &mut p, " held_dev=");
        put_hex(&mut line, &mut p, HELD_DEV as u32);
        put_str(&mut line, &mut p, " held_ref_now=");
        put_hex(&mut line, &mut p, held_ref);
        put_str(&mut line, &mut p, " held_count=");
        put_hex(&mut line, &mut p, HELD_COUNT);
        put_str(&mut line, &mut p, "\n");
        log_raw(&line[..p]);
        flush_log();
    }
}

/// Close the unpin window: clear the flag (re-arming pinning) and
/// release the held shim refs (up to HELD_COUNT) via the saved
/// original Release (direct calls, no hook recursion). Guard:
/// stop the loop immediately when a release returns <= 1, so
/// closing on a reused device can never drop refcount 1 -> 0
/// (any unreleased remainder simply stays as the pin floor).
pub fn reset_unpin_close(reason: &str) {
    unsafe {
        if !UNPIN_WINDOW_ACTIVE {
            return;
        }
        UNPIN_WINDOW_ACTIVE = false;
        let mut line = [0u8; 224];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  DI reset-unpin window CLOSED via ");
        put_str(&mut line, &mut p, reason);
        put_str(&mut line, &mut p, "\n");
        log_raw(&line[..p]);
        if HELD_TAKEN && HELD_DEV != 0 {
            let dev = HELD_DEV;
            let count = HELD_COUNT;
            HELD_TAKEN = false;
            HELD_DEV = 0;
            HELD_COUNT = 0;
            if let Some(f) = G_O_DEV_RELEASE {
                let mut iters = 0u32;
                let mut r = 0u32;
                while iters < count {
                    r = f(dev as *mut c_void);
                    iters += 1;
                    if r <= 1 {
                        break;
                    }
                }
                let mut line = [0u8; 256];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  DI reset-unpin held refs released dev=");
                put_hex(&mut line, &mut p, dev as u32);
                put_str(&mut line, &mut p, " iters=");
                put_hex(&mut line, &mut p, iters);
                put_str(&mut line, &mut p, " of=");
                put_hex(&mut line, &mut p, count);
                put_str(&mut line, &mut p, " final_ref=");
                put_hex(&mut line, &mut p, r);
                put_str(&mut line, &mut p, "\n");
                log_raw(&line[..p]);
            }
        }
        flush_log();
    }
}

extern "system" fn hook_dev_release(self_: *mut c_void) -> u32 {
    unsafe {
        static mut PINNED_LOGGED: u32 = 0;
        let mode = pin_mode();
        let pin_active = mode == 1
            || (mode == 2 && GetTickCount().wrapping_sub(PIN_T0) < 120_000)
            || (mode == 3 && !UNPIN_WINDOW_ACTIVE);
        if pin_active && !self_.is_null() && IsBadReadPtr(self_ as *const c_void, 4) == FALSE {
            let vt = *(self_ as *const *const usize);
            if !vt.is_null()
                && IsBadReadPtr(vt as *const c_void, 8) == FALSE
                && *vt.add(1) != 0
            {
                let addref: extern "system" fn(*mut c_void) -> u32 =
                    core::mem::transmute(*vt.add(1));
                addref(self_);
                if PINNED_LOGGED < 8 {
                    log_str("AYODANCE_SHIM  device pinned (pre-AddRef)\n");
                }
                PINNED_LOGGED += 1;
            }
        }
        let r = G_O_DEV_RELEASE.unwrap()(self_);
        if mode == 3 && UNPIN_WINDOW_ACTIVE {
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI reset-unpin Release passthrough dev=");
            put_hex(&mut line, &mut p, self_ as u32);
            put_str(&mut line, &mut p, " ref=");
            put_hex(&mut line, &mut p, r);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, return_address());
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        if r == 0
            && IsBadReadPtr(0x03C3_3CF0 as *const c_void, 4) == FALSE
            && *(0x03C3_3CF0 as *const u32) == self_ as u32
        {
            *(0x03C3_3CF0 as *mut u32) = 0;
            log_str("AYODANCE_SHIM  device global nulled on final release\n");
        }
        if let Some(i) = find_dev(self_, true) {
            G_DEVS[i].last_release_t = trace_now();
            G_DEVS[i].last_ref = r as i32;
            if r == 0 {
                G_DEVS[i].released = true;
            }
        }
        trace_log("Device.Release", self_, r, 0, r, return_address());
        r
    }
}

extern "system" fn hook_dev_present(
    self_: *mut c_void,
    src: *const c_void,
    dst: *const c_void,
    hwnd_override: *mut c_void,
    restrict: *const c_void,
) -> i32 {
    unsafe {
        let r = G_O_DEV_PRESENT.unwrap()(self_, src, dst, hwnd_override, restrict);
        if UNPIN_WINDOW_ACTIVE {
            reset_unpin_close("Present");
        }
        r
    }
}

extern "system" fn hook_swap_present(
    self_: *mut c_void,
    src: *const c_void,
    dst: *const c_void,
    hwnd_override: *mut c_void,
    restrict: *const c_void,
) -> i32 {
    unsafe {
        let r = G_O_SWAP_PRESENT.unwrap()(self_, src, dst, hwnd_override, restrict);
        if UNPIN_WINDOW_ACTIVE {
            reset_unpin_close("SwapChainPresent");
        }
        r
    }
}

/// Retrieve swapchain 0 via device vtable slot 14 (GetSwapChain)
/// and patch its slot 3 (Present). The AddRef from GetSwapChain
/// is balanced with a direct Release after patching.
fn install_swapchain_hook(device: *mut c_void) {
    unsafe {
        if device.is_null() || IsBadReadPtr(device as *const c_void, 4) != FALSE {
            return;
        }
        let vtbl = *(device as *const *const usize);
        if vtbl.is_null() || IsBadReadPtr(vtbl as *const c_void, 15 * 4) != FALSE {
            return;
        }
        let getswap = *vtbl.add(14);
        if getswap == 0 {
            return;
        }
        let f: extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
            core::mem::transmute(getswap);
        let mut sc: *mut c_void = core::ptr::null_mut();
        let hr = f(device, 0, &mut sc);
        if hr < 0 || sc.is_null() || IsBadReadPtr(sc as *const c_void, 4) != FALSE {
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  swapchain hook skip hr=");
            put_hex(&mut line, &mut p, hr as u32);
            put_str(&mut line, &mut p, " sc=");
            put_hex(&mut line, &mut p, sc as u32);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
            return;
        }
        let svtbl = *(sc as *const *const usize);
        if svtbl.is_null() || IsBadReadPtr(svtbl as *const c_void, 10 * 4) != FALSE {
            return;
        }
        if svtbl as *mut c_void == G_PATCHED_SWAP_VTBL {
            // Already patched: still balance the GetSwapChain ref.
            let rel: extern "system" fn(*mut c_void) -> u32 =
                core::mem::transmute(*svtbl.add(2));
            rel(sc);
            return;
        }
        G_O_SWAP_PRESENT = Some(core::mem::transmute(*svtbl.add(3)));
        patch_vtable_slot(svtbl as *mut c_void, 3, hook_swap_present as *const () as usize as *const c_void);
        G_PATCHED_SWAP_VTBL = svtbl as *mut c_void;
        let rel: extern "system" fn(*mut c_void) -> u32 =
            core::mem::transmute(*svtbl.add(2));
        rel(sc);
        let mut line = [0u8; 224];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  swapchain Present hook installed sc=");
        put_hex(&mut line, &mut p, sc as u32);
        put_str(&mut line, &mut p, " hr=");
        put_hex(&mut line, &mut p, hr as u32);
        put_str(&mut line, &mut p, "\n");
        log_raw(&line[..p]);
    }
}

extern "system" fn hook_dev_reset(self_: *mut c_void, params: *mut c_void) -> i32 {
    unsafe {
        let r = G_O_DEV_RESET.unwrap()(self_, params);
        if let Some(i) = find_dev(self_, true) {
            G_DEVS[i].resets += 1;
        }
        for slot in G_SBS.iter_mut().take(G_SB_COUNT) {
            if slot.parent == self_ as usize && !slot.released {
                slot.invalidated = true;
            }
        }
        trace_log("Device.Reset", self_, params as u32, 0, r as u32, return_address());
        r
    }
}

extern "system" fn hook_dev_light_enable(self_: *mut c_void, idx: u32, enable: i32) -> i32 {
    unsafe {
        let r = G_O_DEV_LIGHT.unwrap()(self_, idx, enable);
        if trace_enabled() {
            let mut line = [0u8; 320];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  trace Device.LightEnable this=");
            put_hex(&mut line, &mut p, self_ as u32);
            put_str(&mut line, &mut p, " idx=");
            put_hex(&mut line, &mut p, idx);
            put_str(&mut line, &mut p, " enable=");
            put_hex(&mut line, &mut p, enable as u32);
            put_str(&mut line, &mut p, " class=");
            put_str(&mut line, &mut p, class_of_device(self_));
            put_str(&mut line, &mut p, " res=");
            put_hex(&mut line, &mut p, r as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, return_address());
            if G_TRACE_LOGGED < 600 {
                G_TRACE_LOGGED += 1;
                emit(&line, p);
            }
        }
        r
    }
}

fn record_sb(sb: *mut c_void, parent: *mut c_void) {
    unsafe {
        if sb.is_null() {
            return;
        }
        for slot in G_SBS.iter().take(G_SB_COUNT) {
            if slot.ptr == sb as usize {
                return;
            }
        }
        if G_SB_COUNT >= 64 {
            return;
        }
        let i = G_SB_COUNT;
        G_SBS[i] = SbTrack {
            ptr: sb as usize,
            parent: parent as usize,
            created_t: trace_now(),
            invalidated: false,
            released: false,
        };
        G_SB_COUNT += 1;
        install_sb_hooks(sb);
    }
}

extern "system" fn hook_dev_create_sb(
    self_: *mut c_void,
    typ: u32,
    out: *mut *mut c_void,
) -> i32 {
    unsafe {
        let r = G_O_DEV_CSB.unwrap()(self_, typ, out);
        if r >= 0 && !out.is_null() && !(*out).is_null() {
            record_sb(*out, self_);
        }
        trace_log(
            "Device.CreateStateBlock",
            self_,
            typ,
            if out.is_null() { 0 } else { *out as u32 },
            r as u32,
            return_address(),
        );
        r
    }
}

extern "system" fn hook_dev_begin_sb(self_: *mut c_void) -> i32 {
    unsafe {
        let r = G_O_DEV_BSB.unwrap()(self_);
        trace_log("Device.BeginStateBlock", self_, 0, 0, r as u32, return_address());
        r
    }
}

extern "system" fn hook_dev_end_sb(self_: *mut c_void, out: *mut *mut c_void) -> i32 {
    unsafe {
        let r = G_O_DEV_ESB.unwrap()(self_, out);
        if r >= 0 && !out.is_null() && !(*out).is_null() {
            record_sb(*out, self_);
        }
        trace_log(
            "Device.EndStateBlock",
            self_,
            if out.is_null() { 0 } else { *out as u32 },
            0,
            r as u32,
            return_address(),
        );
        r
    }
}

extern "system" fn hook_sb_apply(self_: *mut c_void) -> i32 {
    unsafe {
        let r = G_O_SB_APPLY.unwrap()(self_);
        if !trace_enabled() {
            return r;
        }
        let mut parent: *mut c_void = core::ptr::null_mut();
        if !self_.is_null()
            && IsBadReadPtr((self_ as *const u8).add(0xC) as *const c_void, 4) == FALSE
        {
            parent = *((self_ as *const u8).add(0xC) as *const *mut c_void);
        }
        let cls = class_of_device(parent);
        let mut inv = false;
        for slot in G_SBS.iter().take(G_SB_COUNT) {
            if slot.ptr == self_ as usize {
                inv = slot.invalidated;
                break;
            }
        }
        let mut line = [0u8; 384];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  trace StateBlock.Apply sb=");
        put_hex(&mut line, &mut p, self_ as u32);
        put_str(&mut line, &mut p, " parent(+0xC)=");
        put_hex(&mut line, &mut p, parent as u32);
        put_str(&mut line, &mut p, " class=");
        put_str(&mut line, &mut p, cls);
        put_str(&mut line, &mut p, if inv { " invalidated=1" } else { " invalidated=0" });
        put_str(&mut line, &mut p, " res=");
        put_hex(&mut line, &mut p, r as u32);
        put_str(&mut line, &mut p, " caller=");
        put_hex(&mut line, &mut p, return_address());
        let show = G_TRACE_LOGGED < 600 || inv || !cls.starts_with('C');
        G_TRACE_LOGGED += 1;
        if show {
            emit(&line, p);
        }
        r
    }
}

extern "system" fn hook_sb_release(self_: *mut c_void) -> u32 {
    unsafe {
        let r = G_O_SB_RELEASE.unwrap()(self_);
        if r == 0 {
            for slot in G_SBS.iter_mut().take(G_SB_COUNT) {
                if slot.ptr == self_ as usize {
                    slot.released = true;
                }
            }
        }
        trace_log("StateBlock.Release", self_, r, 0, r, return_address());
        r
    }
}

fn install_sb_hooks(sb: *mut c_void) {
    unsafe {
        if sb.is_null() || IsBadReadPtr(sb as *const c_void, 4) != FALSE {
            return;
        }
        let vtbl = *(sb as *const *mut usize);
        if vtbl.is_null()
            || vtbl as *mut c_void == G_PATCHED_SB_VTBL
            || IsBadReadPtr(vtbl as *const c_void, 6 * 4) != FALSE
        {
            return;
        }
        G_O_SB_RELEASE = Some(core::mem::transmute(*vtbl.add(2)));
        G_O_SB_APPLY = Some(core::mem::transmute(*vtbl.add(5)));
        patch_vtable_slot(vtbl as *mut c_void, 2, hook_sb_release as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 5, hook_sb_apply as *const () as usize as *const c_void);
        G_PATCHED_SB_VTBL = vtbl as *mut c_void;
        log_str("AYODANCE_SHIM  stateblock vtable hooks installed\n");
    }
}

fn unwrap_buffer(buf: *mut c_void, what: &str) -> *mut c_void {
    static mut LOGGED: u32 = 0;
    unsafe {
        if buf.is_null() || vtable_in_d3d9(buf) {
            return buf;
        }
        let mut inner: *mut c_void = core::ptr::null_mut();
        if IsBadReadPtr(buf, 4) == FALSE {
            inner = *(buf as *const *mut c_void);
        }
        let substitute = env_flag(b"AYODANCE_UNWRAP_SUB\0");
        if !inner.is_null() && vtable_in_d3d9(inner) {
            if LOGGED < 20 {
                LOGGED += 1;
                let mut line = [0u8; 224];
                let mut q = 0usize;
                put_str(&mut line, &mut q, "AYODANCE_SHIM  unwrap buffer via +0 at ");
                put_str(&mut line, &mut q, what);
                put_str(&mut line, &mut q, " buf=");
                put_hex(&mut line, &mut q, buf as u32);
                put_str(&mut line, &mut q, " inner=");
                put_hex(&mut line, &mut q, inner as u32);
                put_str(&mut line, &mut q, if substitute { " SUBSTITUTED" } else { " (log-only)" });
                emit(&line, q);
            }
            return if substitute { inner } else { buf };
        }
        if (buf as u32) < 0x10000 || IsBadReadPtr((buf as *const u8).add(0x8C) as *const c_void, 4) != FALSE {
            if LOGGED < 20 {
                LOGGED += 1;
                let mut line = [0u8; 224];
                let mut q = 0usize;
                put_str(&mut line, &mut q, "AYODANCE_SHIM  bogus buffer at ");
                put_str(&mut line, &mut q, what);
                put_str(&mut line, &mut q, " buf=");
                put_hex(&mut line, &mut q, buf as u32);
                put_str(&mut line, &mut q, if substitute { " -> NULL" } else { " (log-only)" });
                emit(&line, q);
            }
            return if substitute { core::ptr::null_mut() } else { buf };
        }
        buf
    }
}

extern "system" fn hook_dev_set_stream(
    self_: *mut c_void,
    stream: u32,
    buffer: *mut c_void,
    offset: u32,
    stride: u32,
) -> i32 {
    unsafe {
        G_O_DEV_SETSTREAM.unwrap()(self_, stream, unwrap_buffer(buffer, "SetStreamSource"), offset, stride)
    }
}

extern "system" fn hook_dev_set_indices(self_: *mut c_void, buffer: *mut c_void) -> i32 {
    unsafe {
        G_O_DEV_SETINDICES.unwrap()(self_, unwrap_buffer(buffer, "SetIndices"))
    }
}

fn install_device_hooks(device: *mut c_void) {
    unsafe {
        if device.is_null() || IsBadReadPtr(device as *const c_void, 4) != FALSE {
            return;
        }
        let vtbl = *(device as *const *mut usize);
        if vtbl.is_null()
            || vtbl as *mut c_void == G_PATCHED_DEV_VTBL
            || IsBadReadPtr(vtbl as *const c_void, 105 * 4) != FALSE
        {
            return;
        }
        G_O_DEV_RELEASE = Some(core::mem::transmute(*vtbl.add(2)));
        G_O_DEV_PRESENT = Some(core::mem::transmute(*vtbl.add(17)));
        G_O_DEV_RESET = Some(core::mem::transmute(*vtbl.add(16)));
        G_O_DEV_LIGHT = Some(core::mem::transmute(*vtbl.add(53)));
        G_O_DEV_CSB = Some(core::mem::transmute(*vtbl.add(59)));
        G_O_DEV_BSB = Some(core::mem::transmute(*vtbl.add(60)));
        G_O_DEV_ESB = Some(core::mem::transmute(*vtbl.add(61)));
        G_O_DEV_SETSTREAM = Some(core::mem::transmute(*vtbl.add(100)));
        G_O_DEV_SETINDICES = Some(core::mem::transmute(*vtbl.add(104)));
        patch_vtable_slot(vtbl as *mut c_void, 2, hook_dev_release as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 17, hook_dev_present as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 16, hook_dev_reset as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 53, hook_dev_light_enable as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 59, hook_dev_create_sb as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 60, hook_dev_begin_sb as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 61, hook_dev_end_sb as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 100, hook_dev_set_stream as *const () as usize as *const c_void);
        patch_vtable_slot(vtbl as *mut c_void, 104, hook_dev_set_indices as *const () as usize as *const c_void);
        G_PATCHED_DEV_VTBL = vtbl as *mut c_void;
        log_str("AYODANCE_SHIM  device vtable trace hooks installed\n");
        install_swapchain_hook(device);
    }
}

#[no_mangle]
pub extern "cdecl" fn OnDeviceCreatedC(device: *mut c_void) {
    unsafe {
        if device.is_null() {
            return;
        }
        if UNPIN_WINDOW_ACTIVE {
            reset_unpin_close("CreateDevice");
        }
        if !trace_enabled() {
            install_device_hooks(device);
            return;
        }
        if find_dev(device, true).is_some() {
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  trace Device.Created dev=");
            put_hex(&mut line, &mut p, device as u32);
            put_str(&mut line, &mut p, " t=");
            put_hex(&mut line, &mut p, trace_now());
            emit(&line, p);
        }
        install_device_hooks(device);
    }
}

// -------------------------------------------------- wined3d export loggers --
type PfnW3dApply = Option<extern "system" fn(*mut c_void, *mut c_void) -> i32>;
type PfnW3dReset = Option<extern "system" fn(*mut c_void, *mut c_void) -> i32>;
static mut G_REAL_W3D_APPLY: PfnW3dApply = None;
static mut G_REAL_W3D_RESET: PfnW3dReset = None;

extern "system" fn hook_w3d_apply(sb: *mut c_void, dev: *mut c_void) -> i32 {
    unsafe {
        let r = G_REAL_W3D_APPLY.unwrap()(sb, dev);
        if trace_enabled() {
            let mut gdev = 0u32;
            let mut gdev_w3d = 0u32;
            if IsBadReadPtr(0x03C3_3CF0 as *const c_void, 4) == FALSE {
                gdev = *(0x03C3_3CF0 as *const u32);
                if gdev != 0 && IsBadReadPtr((gdev + 0x74) as *const c_void, 4) == FALSE {
                    gdev_w3d = *((gdev + 0x74) as *const u32);
                }
            }
            let mut line = [0u8; 320];
            let mut q = 0usize;
            put_str(&mut line, &mut q, "AYODANCE_SHIM  trace wined3d_apply sb=");
            put_hex(&mut line, &mut q, sb as u32);
            put_str(&mut line, &mut q, " dev=");
            put_hex(&mut line, &mut q, dev as u32);
            put_str(&mut line, &mut q, " gdev=");
            put_hex(&mut line, &mut q, gdev);
            put_str(&mut line, &mut q, " gdev.w3d(+0x74)=");
            put_hex(&mut line, &mut q, gdev_w3d);
            put_str(
                &mut line,
                &mut q,
                if dev as u32 == gdev_w3d {
                    " MATCH"
                } else if dev as u32 == gdev {
                    " MATCH-RAW"
                } else {
                    " MISMATCH"
                },
            );
            put_str(&mut line, &mut q, " res=");
            put_hex(&mut line, &mut q, r as u32);
            put_str(&mut line, &mut q, " caller=");
            put_hex(&mut line, &mut q, return_address());
            emit(&line, q);
        }
        r
    }
}

extern "system" fn hook_w3d_reset(dev: *mut c_void, params: *mut c_void) -> i32 {
    unsafe {
        let r = G_REAL_W3D_RESET.unwrap()(dev, params);
        if trace_enabled() {
            if let Some(i) = find_dev(dev, true) {
                G_DEVS[i].resets += 1;
            }
            for slot in G_SBS.iter_mut().take(G_SB_COUNT) {
                if !slot.released {
                    slot.invalidated = true;
                }
            }
            trace_log("wined3d.Reset", dev, params as u32, 0, r as u32, return_address());
        }
        r
    }
}

// ------------------------------------------------------------- watcher ----
fn patch_copy_slots(base: *mut c_void) {
    patch_vtable_slot(base, 2, hook_dev_release as *const () as usize as *const c_void);
    patch_vtable_slot(base, 17, hook_dev_present as *const () as usize as *const c_void);
    patch_vtable_slot(base, 16, hook_dev_reset as *const () as usize as *const c_void);
    patch_vtable_slot(base, 53, hook_dev_light_enable as *const () as usize as *const c_void);
    patch_vtable_slot(base, 59, hook_dev_create_sb as *const () as usize as *const c_void);
    patch_vtable_slot(base, 60, hook_dev_begin_sb as *const () as usize as *const c_void);
    patch_vtable_slot(base, 61, hook_dev_end_sb as *const () as usize as *const c_void);
    patch_vtable_slot(base, 100, hook_dev_set_stream as *const () as usize as *const c_void);
    patch_vtable_slot(base, 104, hook_dev_set_indices as *const () as usize as *const c_void);
}

extern "system" fn trace_poll(_lp: LPVOID) -> DWORD {
    unsafe {
        static mut WRAP_PATCHED_FOR: u32 = 0;
        static mut FIX_INNER: i32 = -1;
        static mut STALE_LOGGED: u32 = 0;
        let mut last: u32 = 0;
        loop {
            let mut gdev: u32 = 0;
            if IsBadReadPtr(0x03C3_3CF0 as *const c_void, 4) == FALSE {
                gdev = *(0x03C3_3CF0 as *const u32);
            }
            if gdev == 0 && last != 0 {
                if trace_enabled() {
                    let mut line = [0u8; 128];
                    let mut q = 0usize;
                    put_str(&mut line, &mut q, "AYODANCE_SHIM  trace device-global ");
                    put_hex(&mut line, &mut q, last);
                    put_str(&mut line, &mut q, " -> NULL (released)");
                    emit(&line, q);
                }
                last = 0;
            }
            if gdev != 0
                && IsBadReadPtr(0x03C6_AE40 as *const c_void, 4) == FALSE
                && IsBadReadPtr(gdev as *const c_void, 4) == FALSE
            {
                let wrap0 = *(0x03C6_AE40 as *const u32);
                if wrap0 != 0
                    && wrap0 != WRAP_PATCHED_FOR
                    && IsBadReadPtr(wrap0 as *const c_void, 0x600) == FALSE
                {
                    let genuine_vtbl = *(gdev as *const usize);
                    let mut patched = false;
                    let mut off = 0u32;
                    while off < 0x600 {
                        if *((wrap0 + off) as *const usize) == genuine_vtbl {
                            if trace_enabled() {
                                let mut line = [0u8; 192];
                                let mut q = 0usize;
                                put_str(&mut line, &mut q, "AYODANCE_SHIM  wrapper vtable copy found wrap=");
                                put_hex(&mut line, &mut q, wrap0);
                                put_str(&mut line, &mut q, " off=");
                                put_hex(&mut line, &mut q, off);
                                emit(&line, q);
                            }
                            patch_copy_slots((wrap0 + off) as *mut c_void);
                            WRAP_PATCHED_FOR = wrap0;
                            patched = true;
                            break;
                        }
                        off += 4;
                    }
                    if !patched && G_O_DEV_SETSTREAM.is_some() {
                        let want = G_O_DEV_SETSTREAM.unwrap() as usize;
                        let mut off2 = 0x190u32;
                        while off2 < 0x600 {
                            if *((wrap0 + off2) as *const usize) == want {
                                let copybase = (wrap0 + off2 - 100 * 4) as *mut c_void;
                                if trace_enabled() {
                                    let mut line = [0u8; 192];
                                    let mut q = 0usize;
                                    put_str(&mut line, &mut q, "AYODANCE_SHIM  wrapper copy anchor found wrap=");
                                    put_hex(&mut line, &mut q, wrap0);
                                    put_str(&mut line, &mut q, " copy=");
                                    put_hex(&mut line, &mut q, copybase as u32);
                                    emit(&line, q);
                                }
                                patch_copy_slots(copybase);
                                WRAP_PATCHED_FOR = wrap0;
                                break;
                            }
                            off2 += 4;
                        }
                    }
                }
            }
            if gdev != 0 && IsBadReadPtr(0x03C6_AE40 as *const c_void, 4) == FALSE {
                if FIX_INNER < 0 {
                    FIX_INNER = if env_flag(b"AYODANCE_FIX_WRAPPER_INNER\0") { 1 } else { 0 };
                }
                let wrap = *(0x03C6_AE40 as *const u32);
                if wrap != 0 && IsBadReadPtr(wrap as *const c_void, 4) == FALSE {
                    let inner = *(wrap as *const u32);
                    if inner != gdev {
                        if STALE_LOGGED < 20 {
                            STALE_LOGGED += 1;
                            if trace_enabled() {
                                let mut line = [0u8; 256];
                                let mut q = 0usize;
                                put_str(&mut line, &mut q, "AYODANCE_SHIM  trace wrapper-inner differs wrap=");
                                put_hex(&mut line, &mut q, wrap);
                                put_str(&mut line, &mut q, " inner=");
                                put_hex(&mut line, &mut q, inner);
                                put_str(&mut line, &mut q, " gdev=");
                                put_hex(&mut line, &mut q, gdev);
                                put_str(
                                    &mut line,
                                    &mut q,
                                    if FIX_INNER != 0 {
                                        " -> fixing (AYODANCE_FIX_WRAPPER_INNER=1)"
                                    } else {
                                        " (log-only; overwrite disabled by default)"
                                    },
                                );
                                emit(&line, q);
                            }
                        }
                        if FIX_INNER != 0 {
                            *(wrap as *mut u32) = gdev;
                        }
                    }
                }
            }
            if gdev != 0 && gdev != last {
                let known = find_dev(gdev as *mut c_void, true).is_some();
                if trace_enabled() {
                    let mut line = [0u8; 192];
                    let mut q = 0usize;
                    put_str(&mut line, &mut q, "AYODANCE_SHIM  trace device-global ");
                    put_hex(&mut line, &mut q, last);
                    put_str(&mut line, &mut q, " -> ");
                    put_hex(&mut line, &mut q, gdev);
                    put_str(&mut line, &mut q, " known=");
                    put_hex(&mut line, &mut q, if known { 1 } else { 0 });
                    emit(&line, q);
                }
                install_device_hooks(gdev as *mut c_void);
                last = gdev;
            }
            Sleep(20);
        }
    }
}

pub fn install_trace_hooks() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        // Device watcher + hooks install unconditionally (zero-env play);
        // TRACE_D3D only turns on their logging. wined3d export patching
        // stays opt-in (AYODANCE_TRACE_W3D=1): relay-thunk stack layout
        // shifted args and corrupted the return path (pin-clean run).
        if env_flag(b"AYODANCE_TRACE_W3D\0") {
            let mut w3d = GetModuleHandleA(b"wined3d.dll\0".as_ptr());
            if w3d.is_null() {
                w3d = LoadLibraryA(b"wined3d.dll\0".as_ptr());
            }
            if !w3d.is_null() {
                let t = make_trampoline_var(GetProcAddress(w3d, b"wined3d_stateblock_apply\0".as_ptr()));
                if !t.is_null() {
                    G_REAL_W3D_APPLY = Some(core::mem::transmute(t));
                    patch_export(w3d, b"wined3d_stateblock_apply\0", hook_w3d_apply as *const () as usize as *const c_void);
                }
                let t = make_trampoline_var(GetProcAddress(w3d, b"wined3d_device_reset\0".as_ptr()));
                if !t.is_null() {
                    G_REAL_W3D_RESET = Some(core::mem::transmute(t));
                    patch_export(w3d, b"wined3d_device_reset\0", hook_w3d_reset as *const () as usize as *const c_void);
                }
            }
        }
        CreateThread(
            core::ptr::null(),
            0,
            Some(trace_poll),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        log_str("AYODANCE_SHIM  device watcher installed (wined3d exports opt-in)\n");
    }
}

// ------------------------------------------------------- device decref ----
static mut G_DECREF_SEEN: u32 = 0;
type PfnDeviceDecref = Option<extern "cdecl" fn(*mut c_void) -> LONG>;
static mut G_REAL_DEVICE_DECREF: PfnDeviceDecref = None;
static mut G_DECREF_T0: DWORD = 0;

extern "cdecl" fn shim_device_decref(device: *mut c_void) -> LONG {
    unsafe {
        if device.is_null() {
            return 0;
        }
        static mut GATE: i32 = -1;
        if GATE < 0 {
            GATE = if env_flag(b"AYODANCE_DECREF_ALWAYS\0") { 0 } else { 1 };
        }
        if GATE != 0
            && G_REAL_DEVICE_DECREF.is_some()
            && G_DECREF_T0 != 0
            && GetTickCount().wrapping_sub(G_DECREF_T0) > 5000
        {
            return G_REAL_DEVICE_DECREF.unwrap()(device);
        }
        let now = interlocked_increment(device as *mut LONG);
        if G_DECREF_SEEN < 8 {
            G_DECREF_SEEN += 1;
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  device decref swallowed dev=");
            put_hex(&mut line, &mut p, device as u32);
            put_str(&mut line, &mut p, " ref=");
            put_hex(&mut line, &mut p, now as u32);
            emit(&line, p);
        }
        now
    }
}

pub fn install_device_decref_hook() {
    unsafe {
        if env_flag(b"AYODANCE_DECREF_SWALLOW\0") {
            // C++ checks value == "0"; replicated via raw var read below.
            let mut flag = [0u8; 8];
            let n = GetEnvironmentVariableA(b"AYODANCE_DECREF_SWALLOW\0".as_ptr(), flag.as_mut_ptr(), 8);
            if n > 0 && flag[0] == b'0' && flag[1] == 0 {
                log_str("AYODANCE_SHIM  device-decref swallow disabled by env\n");
                return;
            }
        }
        let mut w3d = GetModuleHandleA(b"wined3d.dll\0".as_ptr());
        if w3d.is_null() {
            w3d = LoadLibraryA(b"wined3d.dll\0".as_ptr());
        }
        if w3d.is_null() {
            log_str("AYODANCE_SHIM  wined3d.dll unavailable, decref hook skipped\n");
            return;
        }
        let target = GetProcAddress(w3d, b"wined3d_device_decref\0".as_ptr());
        if target.is_null() {
            log_str("AYODANCE_SHIM  wined3d_device_decref not exported\n");
            return;
        }
        let tr = make_trampoline_var(target);
        if !tr.is_null() {
            G_REAL_DEVICE_DECREF = Some(core::mem::transmute(tr));
        }
        G_DECREF_T0 = GetTickCount();
        patch_export(w3d, b"wined3d_device_decref\0", shim_device_decref as *const () as usize as *const c_void);
        let mut line = [0u8; 128];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  device-decref hook -> ");
        put_hex(&mut line, &mut p, shim_device_decref as *const () as usize as u32);
        put_str(&mut line, &mut p, " over ");
        put_hex(&mut line, &mut p, target as u32);
        emit(&line, p);
    }
}

// ------------------------------------------------------------ light stubs --
extern "cdecl" fn stub_set_light_enable(_a: *mut c_void, _b: *mut c_void, _c: *mut c_void) -> i32 {
    0
}
extern "cdecl" fn stub_set_light(_a: *mut c_void, _b: *mut c_void) -> i32 {
    0
}

pub fn install_light_stubs() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        if !env_default_on(b"AYODANCE_STUBLIGHT\0", b"AYODANCE_NO_STUBLIGHT\0") {
            return;
        }
        let mut w3d = GetModuleHandleA(b"wined3d.dll\0".as_ptr());
        if w3d.is_null() {
            w3d = LoadLibraryA(b"wined3d.dll\0".as_ptr());
        }
        if w3d.is_null() {
            log_str("AYODANCE_SHIM  wined3d.dll unavailable, light stubs skipped\n");
            return;
        }
        patch_export(
            w3d,
            b"wined3d_stateblock_set_light_enable\0",
            stub_set_light_enable as *const () as usize as *const c_void,
        );
        patch_export(
            w3d,
            b"wined3d_stateblock_set_light\0",
            stub_set_light as *const () as usize as *const c_void,
        );
        log_str("AYODANCE_SHIM  light stubs installed\n");
    }
}

// ------------------------------------------------------------ buffer guard --
type PfnBufferGetParent = Option<extern "system" fn(*mut c_void) -> *mut c_void>;
static mut G_REAL_BUFFER_GET_PARENT: PfnBufferGetParent = None;

extern "system" fn fake_com_stub() -> i32 {
    1
}

extern "system" fn hook_buffer_get_parent(buffer: *mut c_void) -> *mut c_void {
    unsafe {
        if buffer.is_null()
            || (buffer as u32) < 0x10000
            || IsBadReadPtr((buffer as *const u8).add(0x8C) as *const c_void, 4) != FALSE
        {
            static mut BOGUS_LOGGED: u32 = 0;
            if BOGUS_LOGGED < 20 {
                BOGUS_LOGGED += 1;
                let mut line = [0u8; 192];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  buffer_get_parent bogus arg=");
                put_hex(&mut line, &mut p, buffer as u32);
                put_str(&mut line, &mut p, " caller=");
                put_hex(&mut line, &mut p, return_address());
                emit(&line, p);
            }
            static mut FAKE_PARENT: [u8; 0x40] = [0; 0x40];
            static mut FAKE_VTBL: [usize; 32] = [0; 32];
            static mut FAKE_READY: bool = false;
            if !FAKE_READY {
                FAKE_READY = true;
                for slot in FAKE_VTBL.iter_mut() {
                    *slot = fake_com_stub as *const () as usize;
                }
                *(FAKE_PARENT.as_mut_ptr() as *mut usize) = FAKE_VTBL.as_ptr() as usize;
            }
            if env_flag(b"AYODANCE_FAKEPARENT\0") {
                return FAKE_PARENT.as_mut_ptr() as *mut c_void;
            }
            return core::ptr::null_mut();
        }
        G_REAL_BUFFER_GET_PARENT.unwrap()(buffer)
    }
}

pub fn install_buffer_guard() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        if !env_default_on(b"AYODANCE_GUARDBUF\0", b"AYODANCE_NO_GUARDBUF\0") {
            return;
        }
        let mut w3d = GetModuleHandleA(b"wined3d.dll\0".as_ptr());
        if w3d.is_null() {
            w3d = LoadLibraryA(b"wined3d.dll\0".as_ptr());
        }
        if w3d.is_null() {
            return;
        }
        let t = GetProcAddress(w3d, b"wined3d_buffer_get_parent\0".as_ptr());
        if t.is_null() {
            log_str("AYODANCE_SHIM  buffer_get_parent export not found\n");
            return;
        }
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_BUFFER_GET_PARENT = Some(core::mem::transmute(tr));
            patch_export(w3d, b"wined3d_buffer_get_parent\0", hook_buffer_get_parent as *const () as usize as *const c_void);
        }
        log_str("AYODANCE_SHIM  buffer_get_parent guard installed\n");
    }
}
