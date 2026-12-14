// SPDX-License-Identifier: LGPL-2.1-or-later
//! Message/quit/exit hooks, message-box interceptors, loader trace hooks,
//! window watcher, and dump helpers. Port of the corresponding C++ sections.

use crate::ffi::*;
use crate::log::*;
use crate::util::*;
use crate::veh::{log_audition_stack, log_game_frames, watch_cell};
use core::ffi::c_void;

#[inline(always)]
pub fn return_address() -> u32 {
    let v: u32;
    unsafe {
        core::arch::asm!("mov {0:e}, DWORD PTR [ebp+4]", out(reg) v);
    }
    v
}

#[repr(C)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: UINT,
    pub wparam: usize,
    pub lparam: isize,
    pub time: DWORD,
    pub pt_x: i32,
    pub pt_y: i32,
}

type PfnGetMessage = Option<extern "system" fn(*mut MSG, HWND, UINT, UINT) -> i32>;
type PfnPeekMessage =
    Option<extern "system" fn(*mut MSG, HWND, UINT, UINT, UINT) -> BOOL>;
type PfnDestroyWindow = Option<extern "system" fn(HWND) -> BOOL>;

static mut G_REAL_GMA: PfnGetMessage = None;
static mut G_REAL_GMW: PfnGetMessage = None;
static mut G_REAL_PMA: PfnPeekMessage = None;
static mut G_REAL_PMW: PfnPeekMessage = None;
static mut G_REAL_DESTROY: PfnDestroyWindow = None;
static mut DESTROY_GUARD_TID: u32 = 0;
static mut DESTROY_GUARD_HWND: u32 = 0;
static mut DESTROY_GUARD_DEPTH: u32 = 0;
static mut G_PQ_ORIG: Option<extern "system" fn(i32)> = None;

fn hx(v: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    let mut p = 0usize;
    put_hex(&mut b, &mut p, v);
    b
}

// ------------------------------------------------------------- box sites --
pub fn dump_box_sites(caller: u32) {
    unsafe {
        if (0x00CC_2D60..=0x00CC_2DB5).contains(&caller) {
            log_bytes("site1-code", 0x00CC_2D60, 0x60);
            log_bytes("site1-taken", 0x00CC_2D9B, 0x40);
            log_bytes("site1-head", 0x00CC_2C60, 0x100);
            log_bytes("site1-caller", 0x00CC_2C00, 0x200);
            install_crt_exit_hook();
            install_post_quit_iat();
            install_5940_stub();
            crate::xign::install_fake_xign();
            crate::net::install_connect_shim();
            crate::net::install_net_log_shim();
            crate::d3d::install_d3dx_unwrap();
            crate::d3d::install_trace_hooks();
            let slot = *(0x00D4_B458 as *const u32);
            log_export_name("iat-d4b458", slot);
            log_export_name("iat-d4b410", *(0x00D4_B410 as *const u32));
            log_dword("g044", 0x03C5_E044);
            log_dword("g054", 0x03C5_E054);
            write_game_data_dump();
            log_bytes("zcwave-cc2f90", 0x00CC_2F80, 0x200);
            log_bytes("zcwave-wrapper", 0x00CC_2F10, 0x140);
        }
        if (0x00CC_3790..=0x00CC_37E0).contains(&caller) {
            log_bytes("site2-code", 0x00CC_3790, 0x60);
            log_bytes("site2-taken", 0x00CC_37BC, 0x40);
            log_bytes("site2-head", 0x00CC_36A0, 0x100);
        }
    }
}

pub fn redirect_box_return(rsp: u32, caller: u32) {
    unsafe {
        if !env_flag(b"AYODANCE_REDIRECT\0") {
            return;
        }
        let target = match caller {
            0x00CC_2D8B => 0x00CC_2D9B,
            0x00CC_37B4 => 0x00CC_37BC,
            _ => 0,
        };
        if target == 0 {
            return;
        }
        let retslot = rsp as *mut u32;
        if *retslot != caller {
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  box retslot mismatch, skip: ");
            put_hex(&mut line, &mut p, *retslot);
            put_str(&mut line, &mut p, " != ");
            put_hex(&mut line, &mut p, caller);
            emit(&line, p);
            return;
        }
        *retslot = target;
        let mut line = [0u8; 192];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  box return redirected ");
        put_hex(&mut line, &mut p, caller);
        put_str(&mut line, &mut p, " -> ");
        put_hex(&mut line, &mut p, target);
        emit(&line, p);
    }
}

// ---------------------------------------------------------- window watch --
static mut G_SEEN_WND: [usize; 64] = [0; 64];
static mut G_SEEN_VIS: [i32; 64] = [0; 64];
static mut G_SEEN_COUNT: usize = 0;

type PfnPid = Option<extern "system" fn(HWND, *mut DWORD) -> DWORD>;
type PfnClassName = Option<extern "system" fn(HWND, LPSTR, i32) -> i32>;
type PfnWindowText = Option<extern "system" fn(HWND, LPSTR, i32) -> i32>;
type PfnIsVisible = Option<extern "system" fn(HWND) -> BOOL>;
type PfnEnumWindows = Option<extern "system" fn(usize, isize) -> BOOL>;

static mut P_PID: PfnPid = None;
static mut P_CLS: PfnClassName = None;
static mut P_TITLE: PfnWindowText = None;
static mut P_VIS: PfnIsVisible = None;

extern "system" fn probe_window(hwnd: HWND, _lp: isize) -> BOOL {
    unsafe {
        static mut INITED: bool = false;
        if !INITED {
            let u = GetModuleHandleA(b"user32.dll\0".as_ptr());
            let gp = |n: &[u8]| GetProcAddress(u, n.as_ptr());
            let a = gp(b"GetWindowThreadProcessId\0");
            let b = gp(b"GetClassNameA\0");
            let c = gp(b"GetWindowTextA\0");
            let d = gp(b"IsWindowVisible\0");
            if a.is_null() || b.is_null() || c.is_null() || d.is_null() {
                return FALSE;
            }
            P_PID = Some(core::mem::transmute(a));
            P_CLS = Some(core::mem::transmute(b));
            P_TITLE = Some(core::mem::transmute(c));
            P_VIS = Some(core::mem::transmute(d));
            INITED = true;
        }
        let (p_pid, p_cls, p_title, p_vis) = (P_PID.unwrap(), P_CLS.unwrap(), P_TITLE.unwrap(), P_VIS.unwrap());
        let mut pid: DWORD = 0;
        p_pid(hwnd, &mut pid);
        if pid != GetCurrentProcessId() {
            return TRUE;
        }
        let vis = p_vis(hwnd);
        let mut i = 0usize;
        while i < G_SEEN_COUNT {
            if G_SEEN_WND[i] == hwnd as usize && G_SEEN_VIS[i] == vis {
                return TRUE;
            }
            i += 1;
        }
        if i < G_SEEN_COUNT {
            G_SEEN_VIS[i] = vis;
        } else {
            if G_SEEN_COUNT >= 64 {
                return TRUE;
            }
            G_SEEN_WND[G_SEEN_COUNT] = hwnd as usize;
            G_SEEN_VIS[G_SEEN_COUNT] = vis;
            G_SEEN_COUNT += 1;
        }
        let mut cls = [0u8; 64];
        let mut title = [0u8; 128];
        p_cls(hwnd, cls.as_mut_ptr(), cls.len() as i32);
        p_title(hwnd, title.as_mut_ptr(), title.len() as i32);
        let mut line = [0u8; 320];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  window ");
        put_hex(&mut line, &mut p, hwnd as u32);
        put_str(&mut line, &mut p, if vis != FALSE { " visible class=" } else { " hidden class=" });
        if cls[0] != 0 {
            let mut k = 0;
            while cls[k] != 0 {
                put_byte(&mut line, &mut p, cls[k]);
                k += 1;
            }
        }
        put_str(&mut line, &mut p, " title=");
        if title[0] != 0 {
            let mut k = 0;
            while title[k] != 0 {
                put_byte(&mut line, &mut p, title[k]);
                k += 1;
            }
        }
        emit(&line, p);
        TRUE
    }
}

extern "system" fn window_watch(_lp: LPVOID) -> DWORD {
    unsafe {
        let f = GetProcAddress(
            GetModuleHandleA(b"user32.dll\0".as_ptr()),
            b"EnumWindows\0".as_ptr(),
        );
        if f.is_null() {
            return 0;
        }
        let p_enum: PfnEnumWindows = Some(core::mem::transmute(f));
        Sleep(400);
        let mut tick: u32 = 0;
        loop {
            p_enum.unwrap()(probe_window as *const () as usize, 0);
            tick = tick.wrapping_add(1);
            if tick % 3 == 0 {
                let mut line = [0u8; 96];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  alive tick=");
                put_hex(&mut line, &mut p, tick);
                put_str(&mut line, &mut p, " windows-seen=");
                put_hex(&mut line, &mut p, G_SEEN_COUNT as u32);
                emit(&line, p);
            }
            Sleep(2000);
        }
    }
}

pub fn start_window_watch() {
    static mut STARTED: bool = false;
    unsafe {
        if !STARTED {
            STARTED = true;
            CreateThread(
                core::ptr::null(),
                0,
                Some(window_watch),
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            );
        }
    }
}

// -------------------------------------------------------------- quit path --
extern "system" fn hook_post_quit(code: i32) {
    let caller = return_address();
    let mut line = [0u8; 160];
    let mut p = 0usize;
    put_str(&mut line, &mut p, "AYODANCE_SHIM  PostQuit-or-whatever(");
    put_hex(&mut line, &mut p, code as u32);
    put_str(&mut line, &mut p, ") caller=");
    put_hex(&mut line, &mut p, caller);
    if env_flag(b"AYODANCE_NOQUIT\0") {
        put_str(&mut line, &mut p, " SWALLOWED");
        emit(&line, p);
        return;
    }
    put_str(&mut line, &mut p, " forwarding");
    emit(&line, p);
    unsafe {
        if let Some(f) = G_PQ_ORIG {
            f(code);
        }
    }
}

pub fn install_post_quit_iat() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        let cell = 0x00D4_B410 as *mut u32;
        if IsBadReadPtr(cell as *const c_void, 4) != FALSE {
            return;
        }
        let old = *cell;
        log_ptr_module("iat-d4b410", old);
        if old == 0 {
            return;
        }
        let mut md: HMODULE = core::ptr::null_mut();
        if GetModuleHandleExA(4, old as *const u8, &mut md) == FALSE || md.is_null() {
            return;
        }
        let mut path = [0u8; 260];
        if GetModuleFileNameA(md, path.as_mut_ptr(), path.len() as DWORD) == 0 {
            return;
        }
        let mut is_user32 = false;
        for i in 0..path.len().saturating_sub(3) {
            if &path[i..i + 4] == b"user" {
                is_user32 = true;
            }
        }
        if !is_user32 {
            log_str("AYODANCE_SHIM  iat-d4b410 is not user32, left alone\n");
            return;
        }
        G_PQ_ORIG = Some(core::mem::transmute(old as *const c_void));
        let mut prot: DWORD = 0;
        VirtualProtect(cell as *mut c_void, 4, PAGE_READWRITE, &mut prot);
        *cell = hook_post_quit as *const () as usize as u32;
        VirtualProtect(cell as *mut c_void, 4, PAGE_READONLY, &mut prot);
        let mut line = [0u8; 192];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  iat-d4b410 hooked, orig=");
        put_hex(&mut line, &mut p, old);
        emit(&line, p);
    }
}

// --------------------------------------------------------------- CRT exit --
#[export_name = "g_exit_rsp"]
pub static mut G_EXIT_RSP: u32 = 0;
#[export_name = "g_exit_back"]
pub static mut G_EXIT_BACK: u32 = 0;
#[export_name = "g_exit_ebp"]
pub static mut G_EXIT_EBP: u32 = 0;

core::arch::global_asm!(
    ".text",
    ".globl _CrtExitThunk",
    "_CrtExitThunk:",
    "    movl %esp, _g_exit_rsp",
    "    movl %ebp, _g_exit_ebp",
    "    call _ExitLogC",
    "    movl %edi, %edi",
    "    pushl %ebp",
    "    movl %esp, %ebp",
    "    movl _g_exit_back, %eax",
    "    jmp *%eax",
    options(att_syntax),
);

extern "C" {
    fn CrtExitThunk();
}

#[no_mangle]
pub extern "cdecl" fn ExitLogC() {
    unsafe {
        let sp = G_EXIT_RSP;
        let mut line = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  crt-exit code=");
        put_hex(&mut line, &mut p, *(sp.wrapping_add(4) as *const u32));
        put_str(&mut line, &mut p, " flag=");
        put_hex(&mut line, &mut p, *(sp.wrapping_add(8) as *const u32));
        put_str(&mut line, &mut p, " caller=");
        put_hex(&mut line, &mut p, *(sp as *const u32));
        emit(&line, p);
        log_audition_stack("crt-exit-stack");
        let mut ebp = G_EXIT_EBP;
        let mut prev = 0u32;
        for i in 0..12u32 {
            if ebp == 0 || IsBadReadPtr(ebp as *const c_void, 8) != FALSE {
                break;
            }
            let ret = *((ebp + 4) as *const u32);
            let next = *(ebp as *const u32);
            let mut cl = [0u8; 192];
            let mut q = 0usize;
            put_str(&mut cl, &mut q, "AYODANCE_SHIM  crt-exit-chain[");
            put_hex(&mut cl, &mut q, i);
            put_str(&mut cl, &mut q, "] ebp=");
            put_hex(&mut cl, &mut q, ebp);
            put_str(&mut cl, &mut q, " ret=");
            put_hex(&mut cl, &mut q, ret);
            emit(&cl, q);
            if i < 2 && ret > 0x40 {
                let mut tag = [0u8; 32];
                let mut t = 0usize;
                put_str(&mut tag, &mut t, "crt-caller");
                put_hex(&mut tag, &mut t, i);
                let tagstr = core::str::from_utf8(&tag[..t]).unwrap_or("crt-caller");
                log_bytes(tagstr, ret.wrapping_sub(0x30), 0x90);
            }
            if next <= ebp || next == prev {
                break;
            }
            prev = ebp;
            ebp = next;
        }
        log_dword("g64-at-crt-exit", 0x03C4_EC64);
        log_bytes("crt-wrapper-head", 0x00CD_F480, 0x200);
        log_bytes("exit-cand1", 0x00CE_A900, 0x200);
        log_bytes("exit-cand2", 0x00CE_FD80, 0x200);
    }
}

pub fn install_crt_exit_hook() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        let mut exe = GetModuleHandleA(core::ptr::null());
        if exe.is_null() {
            exe = GetModuleHandleA(b"Audition.exe\0".as_ptr());
        }
        if exe.is_null() {
            log_str("AYODANCE_SHIM  exe handle missing, crt-exit hook skipped\n");
            return;
        }
        let target = exe as u32 + (0x00CD_F61D - 0x0040_0000);
        let code = target as *mut u8;
        let mut line = [0u8; 192];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  crt-exit site target=");
        put_hex(&mut line, &mut p, target);
        put_str(&mut line, &mut p, " bytes=");
        if IsBadReadPtr(code as *const c_void, 5) == FALSE {
            for i in 0..5 {
                let b = *code.add(i);
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(b >> 4) as usize]);
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(b & 0xF) as usize]);
            }
        } else {
            put_str(&mut line, &mut p, "unreadable");
        }
        emit(&line, p);
        if IsBadReadPtr(code as *const c_void, 5) != FALSE {
            return;
        }
        if !(code.read() == 0x8B
            && code.add(1).read() == 0xFF
            && code.add(2).read() == 0x55
            && code.add(3).read() == 0x8B
            && code.add(4).read() == 0xEC)
        {
            log_str("AYODANCE_SHIM  crt-exit prologue mismatch, hook skipped\n");
            return;
        }
        G_EXIT_BACK = target + 5;
        let mut old: DWORD = 0;
        VirtualProtect(code as *mut c_void, 16, PAGE_EXECUTE_READWRITE, &mut old);
        let rel = (CrtExitThunk as *const () as usize).wrapping_sub(target as usize + 5) as u32;
        *code = 0xE9;
        *code.add(1) = rel as u8;
        *code.add(2) = (rel >> 8) as u8;
        *code.add(3) = (rel >> 16) as u8;
        *code.add(4) = (rel >> 24) as u8;
        VirtualProtect(code as *mut c_void, 16, old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), code as *const c_void, 16);
        log_str("AYODANCE_SHIM  crt-exit hook installed\n");
    }
}

type PfnPostQuit = Option<extern "system" fn(i32)>;
static mut G_REAL_POST_QUIT: PfnPostQuit = None;

extern "system" fn hook_post_quit_export(code: i32) {
    let caller = return_address();
    let mut line = [0u8; 160];
    let mut p = 0usize;
    put_str(&mut line, &mut p, "AYODANCE_SHIM  PostQuitMessage(");
    put_hex(&mut line, &mut p, code as u32);
    put_str(&mut line, &mut p, ") caller=");
    put_hex(&mut line, &mut p, caller);
    put_str(&mut line, &mut p, " FORWARDED");
    emit(&line, p);
    unsafe {
        flush_log();
        // Forward to the real PostQuitMessage via its trampoline.
        // (Smoke-n2000: swallowing it hung manual Alt+F4 quit with
        // the window closed but the process spinning windowless.)
        if let Some(f) = G_REAL_POST_QUIT {
            f(code);
        }
    }
}

extern "system" fn hook_destroy_window(hwnd: HWND) -> BOOL {
    let caller = return_address();
    let mut md: HMODULE = core::ptr::null_mut();
    let from_wined3d = unsafe {
        GetModuleHandleExA(4, caller as *const u8, &mut md) != FALSE
            && md == GetModuleHandleA(b"wined3d.dll\0".as_ptr())
    };
    let mut line = [0u8; 192];
    let mut p = 0usize;
    put_str(&mut line, &mut p, "AYODANCE_SHIM  DestroyWindow(");
    put_hex(&mut line, &mut p, hwnd as u32);
    put_str(&mut line, &mut p, ") caller=");
    put_hex(&mut line, &mut p, caller);
    put_str(&mut line, &mut p, " tid=");
    put_hex(&mut line, &mut p, unsafe { GetCurrentThreadId() });
    unsafe {
        flush_log();
        if !from_wined3d {
            log_bytes("destroy-caller", caller.wrapping_sub(0x40), 0xC0);
            if let Some(f) = G_REAL_DESTROY {
                // Re-entrancy guard: a real destroy can re-enter
                // this hook for the same hwnd (e.g. from a WM_DESTROY
                // wndproc). Swallow the nested call instead of
                // recursing into the real destroy again.
                let tid = GetCurrentThreadId();
                let hv = hwnd as u32;
                if DESTROY_GUARD_DEPTH > 0
                    && DESTROY_GUARD_TID == tid
                    && DESTROY_GUARD_HWND == hv
                {
                    put_str(&mut line, &mut p, " NESTED-SWALLOWED");
                    emit(&line, p);
                    return TRUE;
                }
                let (prev_tid, prev_hwnd, prev_depth) = (
                    DESTROY_GUARD_TID,
                    DESTROY_GUARD_HWND,
                    DESTROY_GUARD_DEPTH,
                );
                DESTROY_GUARD_TID = tid;
                DESTROY_GUARD_HWND = hv;
                DESTROY_GUARD_DEPTH += 1;
                put_str(&mut line, &mut p, " FORWARDED");
                emit(&line, p);
                let r = f(hwnd);
                DESTROY_GUARD_TID = prev_tid;
                DESTROY_GUARD_HWND = prev_hwnd;
                DESTROY_GUARD_DEPTH = prev_depth;
                let mut l2 = [0u8; 128];
                let mut q = 0usize;
                put_str(&mut l2, &mut q, "AYODANCE_SHIM  DestroyWindow forwarded returned ");
                put_hex(&mut l2, &mut q, r as u32);
                emit(&l2, q);
                return r;
            }
            put_str(&mut line, &mut p, " SWALLOWED-NO-REAL");
            emit(&line, p);
            return TRUE;
        }
    }
    put_str(&mut line, &mut p, " SWALLOWED (wined3d fake window)");
    emit(&line, p);
    TRUE
}

/// Fixed 5-byte hotpatch trampoline (mov edi,edi; push ebp; mov ebp,esp).
pub fn make_trampoline(target: *const c_void) -> *mut c_void {
    unsafe {
        if target.is_null() || IsBadReadPtr(target, 5) != FALSE {
            return core::ptr::null_mut();
        }
        let code = target as *const u8;
        if !(code.read() == 0x8B
            && code.add(1).read() == 0xFF
            && code.add(2).read() == 0x55
            && code.add(3).read() == 0x8B
            && code.add(4).read() == 0xEC)
        {
            return core::ptr::null_mut();
        }
        let tr = VirtualAlloc(
            core::ptr::null_mut(),
            16,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;
        if tr.is_null() {
            return core::ptr::null_mut();
        }
        for i in 0..5 {
            *tr.add(i) = *code.add(i);
        }
        let rel = (target as usize + 5).wrapping_sub(tr as usize + 10) as u32;
        *tr.add(5) = 0xE9;
        *tr.add(6) = rel as u8;
        *tr.add(7) = (rel >> 8) as u8;
        *tr.add(8) = (rel >> 16) as u8;
        *tr.add(9) = (rel >> 24) as u8;
        let mut old: DWORD = 0;
        VirtualProtect(tr as *mut c_void, 16, PAGE_EXECUTE_READ, &mut old);
        FlushInstructionCache(GetCurrentProcess(), tr as *const c_void, 16);
        tr as *mut c_void
    }
}

fn log_msg_event(what: &str, id: u32, hwnd: u32, wparam: u32) {
    let caller = return_address();
    let mut line = [0u8; 192];
    let mut p = 0usize;
    put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
    put_str(&mut line, &mut p, what);
    put_str(&mut line, &mut p, " msg=");
    put_hex(&mut line, &mut p, id);
    put_str(&mut line, &mut p, " hwnd=");
    put_hex(&mut line, &mut p, hwnd);
    put_str(&mut line, &mut p, " wParam=");
    put_hex(&mut line, &mut p, wparam);
    put_str(&mut line, &mut p, " caller=");
    put_hex(&mut line, &mut p, caller);
    emit(&line, p);
}

/// Novelty gate for message-wait ENTER/EXIT logging: returns the
/// per-caller log count when this call should be logged (first 3
/// per caller, then re-armed every 30s), 0 when suppressed. The
/// normal pump caller burns its budget early; a park in a
/// different code path shows up as a fresh caller.
static mut MSGWAIT_TABLE: [(u32, u32, u32); 32] = [(0, 0, 0); 32];
static mut MSGWAIT_NEXT: usize = 0;
fn msgwait_gate(caller: u32) -> u32 {
    unsafe {
        if !in_client_image(caller) && !wait_log_worthy(caller) {
            return 0;
        }
        let now = log_now_ms();
        for slot in MSGWAIT_TABLE.iter_mut() {
            if slot.0 == caller {
                if slot.1 < 3 || now.wrapping_sub(slot.2) > 30000 {
                    slot.1 += 1;
                    slot.2 = now;
                    return slot.1;
                }
                return 0;
            }
        }
        let i = MSGWAIT_NEXT % 32;
        MSGWAIT_NEXT += 1;
        MSGWAIT_TABLE[i] = (caller, 1, now);
        1
    }
}

fn log_wait_enter(what: &str, caller: u32, extra: &str, count: u32) {
    unsafe {
        let mut line = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, what);
        put_str(&mut line, &mut p, " ENTER caller=");
        put_hex(&mut line, &mut p, caller);
        put_str(&mut line, &mut p, " tid=");
        put_hex(&mut line, &mut p, GetCurrentThreadId());
        put_str(&mut line, &mut p, " ");
        put_str(&mut line, &mut p, extra);
        put_str(&mut line, &mut p, "\n");
        log_raw(&line[..p]);
        if count == 1 {
            log_bytes("wait-caller", caller.wrapping_sub(0x40), 0xC0);
        }
    }
}

fn di_flags_for(iface: usize) -> u32 {
    unsafe {
        for slot in DI_FLAGS.iter() {
            if slot.0 == iface {
                return slot.1;
            }
        }
        0
    }
}

/// v4: full reacquire cycle run ON THE GAME MAIN THREAD (from the
/// GetMessageW/PeekMessageW/MsgWait hooks): Unacquire ->
/// SetCooperativeLevel(saved hwnd/flags) -> Acquire -> verify via
/// GetDeviceState with the exact per-device cbData. Background-
/// thread Acquire returned success in v3 yet input stayed dead;
/// the backend apparently only (re)registers delivery when the
/// owning thread drives it.
fn di_mainthread_cycle(reason: &str) {
    unsafe {
        let gh = DI_GAME_HWND;
        for i in 0..16 {
            let (iface, orig_acq, _a, orig_gs, cb) = DEVICES[i];
            if iface == 0 || orig_acq == 0 {
                continue;
            }
            let vt = vtable_of(iface as *mut c_void);
            let rec = dev_vt_lookup(vt);
            let mut hr_u = 0i32;
            if let Some(r) = rec {
                if r.1 != 0 {
                    let fu: extern "system" fn(*mut c_void) -> i32 =
                        core::mem::transmute(r.1);
                    hr_u = fu(iface as *mut c_void);
                }
            }
            let mut hr_coop = -1i32;
            let flags = di_flags_for(iface);
            if flags != 0 {
                if let Some(r) = rec {
                    if r.3 != 0 {
                        let fs: extern "system" fn(*mut c_void, HWND, DWORD) -> i32 =
                            core::mem::transmute(r.3);
                        hr_coop = fs(iface as *mut c_void, gh as *mut c_void, flags);
                    }
                }
            }
            let fa: extern "system" fn(*mut c_void) -> i32 =
                core::mem::transmute(orig_acq);
            let hr_a = fa(iface as *mut c_void);
            let mut hr_state = 0i32;
            if orig_gs != 0 {
                let fgs: extern "system" fn(*mut c_void, u32, *mut c_void) -> i32 =
                    core::mem::transmute(orig_gs);
                let mut buf = [0u8; 512];
                hr_state = fgs(
                    iface as *mut c_void,
                    if cb == 0 { 256 } else { cb },
                    buf.as_mut_ptr() as *mut c_void,
                );
            }
            if DEVICES[i].0 == iface {
                DEVICES[i].2 = hr_state >= 0;
            }
            let mut line = [0u8; 256];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI main-cycle dev=");
            put_hex(&mut line, &mut p, iface as u32);
            put_str(&mut line, &mut p, " reason=");
            put_str(&mut line, &mut p, reason);
            put_str(&mut line, &mut p, " unacq_hr=");
            put_hex(&mut line, &mut p, hr_u as u32);
            put_str(&mut line, &mut p, " setcoop_hr=");
            put_hex(&mut line, &mut p, hr_coop as u32);
            put_str(&mut line, &mut p, " acq_hr=");
            put_hex(&mut line, &mut p, hr_a as u32);
            put_str(&mut line, &mut p, " state_hr=");
            put_hex(&mut line, &mut p, hr_state as u32);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        flush_log();
    }
}

/// Poll foreground state from the game main thread (called from
/// GetMessageW/PeekMessageW/MsgWaitForMultipleObjectsEx hooks,
/// throttled to 250ms). On focus regain: post synthetic
/// WM_ACTIVATEAPP(1)/WM_ACTIVATE(WA_ACTIVE) to the coop hwnd (the
/// game never reacquires by itself after alt-tab; its pump loop
/// also keeps Unacquiring while its internal active flag is
/// false) and run the main-thread reacquire cycle.
fn di_mainthread_focus_check() {
    unsafe {
        static mut LAST_POLL: u32 = 0;
        static mut WAS_FOCUSED: bool = true;
        static mut INIT: bool = false;
        if DI_GAME_HWND == 0 {
            return;
        }
        let tid = GetCurrentThreadId();
        let tid_ok = (DI_OWNER_TID != 0 && tid == DI_OWNER_TID)
            || (DI_PUMP_TID != 0 && tid == DI_PUMP_TID)
            || (DI_OWNER_TID == 0 && DI_PUMP_TID == 0);
        if !tid_ok {
            return;
        }
        // v5 latch: watcher sets DI_REACQUIRE_REQ on focus regain
        // or verified loss; consume on this very next main-thread
        // hook return (the 7167ms MsgWait cycle can otherwise miss
        // short away-windows entirely - observed in v4).
        let req = DI_REACQUIRE_REQ;
        if req != 0 {
            DI_REACQUIRE_REQ = 0;
            if req == 1 {
                let r1 = PostMessageA(DI_GAME_HWND as *mut c_void, 0x1C, 1, 0);
                let r2 = PostMessageA(DI_GAME_HWND as *mut c_void, 0x06, 1, 0);
                let mut line = [0u8; 224];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  DI synthetic activation posted (latch) actapp=");
                put_hex(&mut line, &mut p, r1 as u32);
                put_str(&mut line, &mut p, " activate=");
                put_hex(&mut line, &mut p, r2 as u32);
                put_str(&mut line, &mut p, "\n");
                log_raw(&line[..p]);
                flush_log();
            }
            di_mainthread_cycle(if req == 1 { "latch-focus" } else { "latch-lost" });
            return;
        }
        let now = GetTickCount();
        if now.wrapping_sub(LAST_POLL) < 250 {
            return;
        }
        LAST_POLL = now;
        let focused = GetForegroundWindow() as u32 == DI_GAME_HWND;
        if !INIT {
            WAS_FOCUSED = focused;
            INIT = true;
            return;
        }
        if focused && !WAS_FOCUSED {
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI main focus regained gh=");
            put_hex(&mut line, &mut p, DI_GAME_HWND);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
            let r1 = PostMessageA(DI_GAME_HWND as *mut c_void, 0x1C, 1, 0);
            let r2 = PostMessageA(DI_GAME_HWND as *mut c_void, 0x06, 1, 0);
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI synthetic activation posted actapp=");
            put_hex(&mut line, &mut p, r1 as u32);
            put_str(&mut line, &mut p, " activate=");
            put_hex(&mut line, &mut p, r2 as u32);
            put_str(&mut line, &mut p, " (WM_ACTIVATEAPP=1 WM_ACTIVATE=WA_ACTIVE)\n");
            log_raw(&line[..p]);
            flush_log();
            di_mainthread_cycle("focus-regain");
        }
        WAS_FOCUSED = focused;
    }
}

extern "system" fn hook_get_message_a(m: *mut MSG, h: HWND, f1: UINT, f2: UINT) -> i32 {
    unsafe {
        let caller = return_address();
        let logged = msgwait_gate(caller);
        if logged > 0 {
            log_wait_enter("GetMessageA", caller, "", logged);
        }
        let r = G_REAL_GMA.unwrap()(m, h, f1, f2);
        if logged > 0 {
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  GetMessageA EXIT r=");
            put_hex(&mut line, &mut p, r as u32);
            if r > 0 && !m.is_null() && IsBadReadPtr(m as *const c_void, 8) == FALSE {
                put_str(&mut line, &mut p, " msg=");
                put_hex(&mut line, &mut p, (*m).message);
            }
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        if r <= 0 {
            log_msg_event("GetMessageA-quit", 0x12, 0, r as u32);
        }
        r
    }
}
extern "system" fn hook_get_message_w(m: *mut MSG, h: HWND, f1: UINT, f2: UINT) -> i32 {
    unsafe {
        let caller = return_address();
        let logged = msgwait_gate(caller);
        if logged > 0 {
            log_wait_enter("GetMessageW", caller, "", logged);
        }
        let r = G_REAL_GMW.unwrap()(m, h, f1, f2);
        if logged > 0 {
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  GetMessageW EXIT r=");
            put_hex(&mut line, &mut p, r as u32);
            if r > 0 && !m.is_null() && IsBadReadPtr(m as *const c_void, 8) == FALSE {
                put_str(&mut line, &mut p, " msg=");
                put_hex(&mut line, &mut p, (*m).message);
            }
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        if r <= 0 {
            log_msg_event("GetMessageW-quit", 0x12, 0, r as u32);
        }
        if r > 0
            && !m.is_null()
            && IsBadReadPtr(m as *const c_void, 8) == FALSE
            && (*m).hwnd as u32 == DI_GAME_HWND
            && DI_GAME_HWND != 0
            && matches!((*m).message, 0x1C | 0x06 | 0x07)
        {
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI activation msg=");
            put_hex(&mut line, &mut p, (*m).message);
            put_str(&mut line, &mut p, " wparam=");
            put_hex(&mut line, &mut p, (*m).wparam as u32);
            put_str(&mut line, &mut p, " lparam=");
            put_hex(&mut line, &mut p, (*m).lparam as u32);
            put_str(&mut line, &mut p, " tid=");
            put_hex(&mut line, &mut p, GetCurrentThreadId());
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        di_mainthread_focus_check();
        r
    }
}
extern "system" fn hook_peek_message_a(
    m: *mut MSG,
    h: HWND,
    f1: UINT,
    f2: UINT,
    flags: UINT,
) -> BOOL {
    unsafe {
        let r = G_REAL_PMA.unwrap()(m, h, f1, f2, flags);
        if r != FALSE && !m.is_null() {
            let msg = (*m).message;
            if msg == 0x12 || msg == 0x10 || msg == 0x2 {
                log_msg_event("PeekMessageA", msg, (*m).hwnd as u32, (*m).wparam as u32);
            }
        }
        r
    }
}
extern "system" fn hook_peek_message_w(
    m: *mut MSG,
    h: HWND,
    f1: UINT,
    f2: UINT,
    flags: UINT,
) -> BOOL {
    unsafe {
        let r = G_REAL_PMW.unwrap()(m, h, f1, f2, flags);
        if r != FALSE && !m.is_null() {
            let msg = (*m).message;
            if msg == 0x12 || msg == 0x10 || msg == 0x2 {
                log_msg_event("PeekMessageW", msg, (*m).hwnd as u32, (*m).wparam as u32);
            } else if DI_GAME_HWND != 0
                && (*m).hwnd as u32 == DI_GAME_HWND
                && matches!(msg, 0x1C | 0x06 | 0x07)
            {
                let mut line = [0u8; 192];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  DI activation(peek) msg=");
                put_hex(&mut line, &mut p, msg);
                put_str(&mut line, &mut p, " wparam=");
                put_hex(&mut line, &mut p, (*m).wparam as u32);
                put_str(&mut line, &mut p, " lparam=");
                put_hex(&mut line, &mut p, (*m).lparam as u32);
                put_str(&mut line, &mut p, " tid=");
                put_hex(&mut line, &mut p, GetCurrentThreadId());
                put_str(&mut line, &mut p, "\n");
                log_raw(&line[..p]);
            }
        }
        di_mainthread_focus_check();
        r
    }
}

fn install_msg_hooks(u: HMODULE) {
    unsafe {
        let t = GetProcAddress(u, b"GetMessageA\0".as_ptr());
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_GMA = Some(core::mem::transmute(tr));
            patch_export(u, b"GetMessageA\0", hook_get_message_a as *const () as usize as *const c_void);
        }
        let t = GetProcAddress(u, b"GetMessageW\0".as_ptr());
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_GMW = Some(core::mem::transmute(tr));
            patch_export(u, b"GetMessageW\0", hook_get_message_w as *const () as usize as *const c_void);
        }
        let t = GetProcAddress(u, b"PeekMessageA\0".as_ptr());
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_PMA = Some(core::mem::transmute(tr));
            patch_export(u, b"PeekMessageA\0", hook_peek_message_a as *const () as usize as *const c_void);
        }
        let t = GetProcAddress(u, b"PeekMessageW\0".as_ptr());
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_PMW = Some(core::mem::transmute(tr));
            patch_export(u, b"PeekMessageW\0", hook_peek_message_w as *const () as usize as *const c_void);
        }
    }
}

pub fn write_range_dump(path: &[u8], lo: u32, hi: u32) {
    unsafe {
        let f = CreateFileA(
            path.as_ptr(),
            GENERIC_WRITE,
            0x1,
            core::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        );
        if f.is_null() || f == INVALID_HANDLE_VALUE {
            log_str("AYODANCE_SHIM  range dump open failed\n");
            return;
        }
        const CHUNK: u32 = 0x10000;
        let zero = VirtualAlloc(
            core::ptr::null_mut(),
            CHUNK as usize,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        ) as *mut u8;
        let mut written: DWORD = 0;
        let mut addr = lo;
        while addr < hi {
            let src = if IsBadReadPtr(addr as *const c_void, CHUNK as usize) != FALSE {
                zero as *const c_void
            } else {
                addr as *const c_void
            };
            WriteFile(f, src, CHUNK, &mut written, core::ptr::null_mut());
            addr = addr.wrapping_add(CHUNK);
        }
        CloseHandle(f);
        log_str("AYODANCE_SHIM  range dump written\n");
    }
}

pub fn write_game_data_dump() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        write_range_dump(
            b"Z:\\tmp\\opencode\\ayodance-shim\\gamedata.bin\0",
            0x00D4_B000,
            0x011A_7000,
        );
        write_range_dump(
            b"Z:\\tmp\\opencode\\ayodance-shim\\gametext.bin\0",
            0x0040_0000,
            0x00D4_B000,
        );
    }
}

pub fn install_quit_hooks() {
    unsafe {
        let u = GetModuleHandleA(b"user32.dll\0".as_ptr());
        if u.is_null() {
            return;
        }
        let pq = GetProcAddress(u, b"PostQuitMessage\0".as_ptr());
        let pq_tr = make_trampoline_var(pq);
        if !pq_tr.is_null() {
            G_REAL_POST_QUIT = Some(core::mem::transmute(pq_tr));
            patch_export(u, b"PostQuitMessage\0", hook_post_quit_export as *const () as usize as *const c_void);
            log_str("AYODANCE_SHIM  postquit trampoline ok (forwarding)\n");
        } else {
            // No trampoline: leave the export unpatched so quits work
            // natively. NEVER fall back to the raw target address
            // (patch_export would make it recurse into our hook).
            log_str("AYODANCE_SHIM  postquit trampoline failed; export left unpatched\n");
        }
        let t = GetProcAddress(u, b"DestroyWindow\0".as_ptr());
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_DESTROY = Some(core::mem::transmute(tr));
            log_str("AYODANCE_SHIM  destroy trampoline ok\n");
        } else {
            // No trampoline: leave G_REAL_DESTROY unset. NEVER fall
            // back to the raw target address -- patch_export inline-
            // hooks those bytes with a jmp to our hook, so calling
            // the target directly recurses into HookDestroyWindow
            // forever (observed: 1202 nested forwards, then freeze).
            log_str("AYODANCE_SHIM  destroy trampoline failed; NONE (non-wined3d destroys will swallow)\n");
        }
        patch_export(u, b"DestroyWindow\0", hook_destroy_window as *const () as usize as *const c_void);
        install_msg_hooks(u);
    }
}

pub fn log_export_name(tag: &str, addr: u32) {
    unsafe {
        let mut line = [0u8; 384];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, tag);
        put_str(&mut line, &mut p, " addr=");
        put_hex(&mut line, &mut p, addr);
        put_str(&mut line, &mut p, " export=");
        let mut md: HMODULE = core::ptr::null_mut();
        let mut done = false;
        if addr == 0
            || GetModuleHandleExA(4, addr as *const u8, &mut md) == FALSE
            || md.is_null()
        {
            put_str(&mut line, &mut p, "none");
            done = true;
        }
        if !done {
            let base = md as *const u8;
            if IsBadReadPtr(base as *const c_void, 64) != FALSE || *(base as *const u16) != 0x5A4D {
                put_str(&mut line, &mut p, "bad-dos");
                done = true;
            } else {
                let e_lfanew = *(base.add(0x3C) as *const i32);
                let nt = base.add(e_lfanew as usize);
                if e_lfanew <= 0
                    || IsBadReadPtr(nt as *const c_void, 24 + 96) != FALSE
                    || *(nt as *const u32) != 0x4550
                {
                    put_str(&mut line, &mut p, "bad-nt");
                    done = true;
                } else if *(nt.add(24 + 96) as *const u32) == 0 {
                    put_str(&mut line, &mut p, "no-exports");
                    done = true;
                } else {
                    let opt = nt.add(24);
                    let exp_rva = *(opt.add(96) as *const u32);
                    let exp = base.add(exp_rva as usize);
                    if IsBadReadPtr(exp as *const c_void, 40) != FALSE {
                        put_str(&mut line, &mut p, "bad-exp");
                    } else {
                        let num_names = *(exp.add(24) as *const u32);
                        let addr_names = *(exp.add(32) as *const u32) as usize;
                        let addr_ords = *(exp.add(36) as *const u32) as usize;
                        let addr_funcs = *(exp.add(28) as *const u32) as usize;
                        let names = base.add(addr_names) as *const u32;
                        let ords = base.add(addr_ords) as *const u16;
                        let funcs = base.add(addr_funcs) as *const u32;
                        let target_rva = addr - md as u32;
                        let mut found = false;
                        for i in 0..num_names as usize {
                            if IsBadReadPtr(ords.add(i) as *const c_void, 2) != FALSE
                                || IsBadReadPtr(names.add(i) as *const c_void, 4) != FALSE
                            {
                                break;
                            }
                            if *funcs.add(*ords.add(i) as usize) == target_rva {
                                let nm = base.add(*names.add(i) as usize);
                                if IsBadReadPtr(nm as *const c_void, 2) == FALSE {
                                    let mut k = 0usize;
                                    while *nm.add(k) != 0 && p < line.len() - 4 {
                                        put_byte(&mut line, &mut p, *nm.add(k));
                                        k += 1;
                                    }
                                }
                                found = true;
                                break;
                            }
                        }
                        if !found {
                            put_str(&mut line, &mut p, "<unnamed>");
                        }
                    }
                }
            }
        }
        emit(&line, p);
    }
}

pub fn install_5940_stub() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        if !env_flag(b"AYODANCE_STUB5940\0") {
            return;
        }
        let mut exe = GetModuleHandleA(core::ptr::null());
        if exe.is_null() {
            exe = GetModuleHandleA(b"Audition.exe\0".as_ptr());
        }
        if exe.is_null() {
            return;
        }
        let target = exe as u32 + (0x009C_5940 - 0x0040_0000);
        let code = target as *mut u8;
        if IsBadReadPtr(code as *const c_void, 6) != FALSE {
            return;
        }
        if code.read() != 0xFF || code.add(1).read() != 0x15 {
            return;
        }
        DONE = true;
        let mut old: DWORD = 0;
        VirtualProtect(code as *mut c_void, 16, PAGE_EXECUTE_READWRITE, &mut old);
        *code = 0x33;
        *code.add(1) = 0xC0;
        *code.add(2) = 0xC3;
        VirtualProtect(code as *mut c_void, 16, old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), code as *const c_void, 16);
        log_str("AYODANCE_SHIM  5940 stubbed to return 0\n");
    }
}

// ------------------------------------------------------- loader trace hooks --
type PfnLoadA = Option<extern "system" fn(LPCSTR) -> HMODULE>;
type PfnLoadW = Option<extern "system" fn(LPCWSTR) -> HMODULE>;
type PfnGpa = Option<extern "system" fn(HMODULE, LPCSTR) -> FARPROC>;

static mut G_REAL_LOADA: PfnLoadA = None;
static mut G_REAL_LOADW: PfnLoadW = None;
static mut G_REAL_GPA: PfnGpa = None;
static mut G_GPA_LOGGED: u32 = 0;

pub fn in_client_image(addr: u32) -> bool {
    (0x0040_0000..0x0440_0000).contains(&addr)
}

extern "system" fn hook_load_library_a(path: LPCSTR) -> HMODULE {
    unsafe {
        let r = G_REAL_LOADA.unwrap()(path);
        let caller = return_address();
        if !path.is_null() && in_client_image(caller) && IsBadReadPtr(path as *const c_void, 1) == FALSE {
            let mut line = [0u8; 256];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  LoadLibraryA ");
            let mut k = 0usize;
            loop {
                let c = *path.add(k);
                if c == 0 || p >= 180 {
                    break;
                }
                put_byte(&mut line, &mut p, c);
                k += 1;
            }
            put_str(&mut line, &mut p, " -> ");
            put_hex(&mut line, &mut p, r as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, caller);
            emit(&line, p);
        }
        r
    }
}

extern "system" fn hook_load_library_w(path: LPCWSTR) -> HMODULE {
    unsafe {
        let r = G_REAL_LOADW.unwrap()(path);
        let caller = return_address();
        if !path.is_null() && in_client_image(caller) && IsBadReadPtr(path as *const c_void, 2) == FALSE {
            let mut line = [0u8; 256];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  LoadLibraryW ");
            let mut k = 0usize;
            loop {
                let c = *path.add(k);
                if c == 0 || p >= 180 {
                    break;
                }
                put_byte(&mut line, &mut p, c as u8);
                k += 1;
            }
            put_str(&mut line, &mut p, " -> ");
            put_hex(&mut line, &mut p, r as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, caller);
            emit(&line, p);
        }
        r
    }
}

extern "system" fn hook_get_proc_address(md: HMODULE, name: LPCSTR) -> FARPROC {
    unsafe {
        let r = G_REAL_GPA.unwrap()(md, name);
        let caller = return_address();
        if in_client_image(caller) && G_GPA_LOGGED < 300 {
            G_GPA_LOGGED += 1;
            let mut line = [0u8; 256];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  GetProcAddress mod=");
            put_hex(&mut line, &mut p, md as u32);
            put_str(&mut line, &mut p, " name=");
            if name.is_null() {
                put_str(&mut line, &mut p, "null");
            } else if (name as u32) < 0x10000 {
                put_str(&mut line, &mut p, "ordinal_");
                put_hex(&mut line, &mut p, name as u32);
            } else if IsBadReadPtr(name as *const c_void, 1) == FALSE {
                let mut k = 0usize;
                loop {
                    let c = *name.add(k);
                    if c == 0 || p >= 200 {
                        break;
                    }
                    put_byte(&mut line, &mut p, c);
                    k += 1;
                }
            } else {
                put_str(&mut line, &mut p, "badptr");
            }
            put_str(&mut line, &mut p, " -> ");
            put_hex(&mut line, &mut p, r as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, caller);
            emit(&line, p);
        }
        r
    }
}

pub fn install_xign_trace_hooks() {
    unsafe {
        if !env_flag(b"AYODANCE_XTRACE\0") {
            return;
        }
        let k = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        if k.is_null() {
            return;
        }
        log_bytes(
            "prologue-LoadLibraryA",
            GetProcAddress(k, b"LoadLibraryA\0".as_ptr()) as u32,
            16,
        );
        log_bytes(
            "prologue-GetProcAddress",
            GetProcAddress(k, b"GetProcAddress\0".as_ptr()) as u32,
            16,
        );
        let t = make_trampoline(GetProcAddress(k, b"LoadLibraryA\0".as_ptr()));
        if !t.is_null() {
            G_REAL_LOADA = Some(core::mem::transmute(t));
            patch_export(k, b"LoadLibraryA\0", hook_load_library_a as *const () as usize as *const c_void);
        }
        let t = make_trampoline(GetProcAddress(k, b"LoadLibraryW\0".as_ptr()));
        if !t.is_null() {
            G_REAL_LOADW = Some(core::mem::transmute(t));
            patch_export(k, b"LoadLibraryW\0", hook_load_library_w as *const () as usize as *const c_void);
        }
        let t = make_trampoline(GetProcAddress(k, b"GetProcAddress\0".as_ptr()));
        if !t.is_null() {
            G_REAL_GPA = Some(core::mem::transmute(t));
            patch_export(k, b"GetProcAddress\0", hook_get_proc_address as *const () as usize as *const c_void);
        }
        log_str("AYODANCE_SHIM  xigncode trace hooks installed\n");
    }
}

// ------------------------------------------------------------ exit process --
extern "system" fn hook_exit_process(code: UINT) {
    unsafe {
        static mut REAL_EXIT: Option<extern "system" fn(UINT)> = None;
        let caller = return_address();
        let mut line = [0u8; 128];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ExitProcess(");
        put_hex(&mut line, &mut p, code);
        put_str(&mut line, &mut p, ") from ");
        put_hex(&mut line, &mut p, caller);
        put_str(&mut line, &mut p, " forwarding to RtlExitUserProcess\n");
        log_raw(&line[..p]);
        flush_log();
        log_bytes("exit-site", caller.wrapping_sub(0x40), 0x90);
        log_audition_stack("exit-stack");
        log_bytes("exit-caller-a", 0x00CC_7010, 0xC0);
        log_bytes("exit-caller-b", 0x00CD_F5E0, 0xC0);
        log_bytes("exit-caller-c", 0x00CC_9900, 0x80);
        log_dword("cb70", 0x03C4_EC70);
        log_dword("cb4c", 0x03C4_EC4C);
        log_dword("cb50", 0x03C4_EC50);
        log_dword("cb54", 0x03C4_EC54);
        log_dword("xignresult2", 0x03D0_2510);
        log_bytes("crt-region", 0x00CD_F5A0, 0x300);
        log_dword("iat-d4b1d4", 0x00D4_B1D4);
        log_dword("iat-d4b1d8", 0x00D4_B1D8);
        log_dword("iat-d4b1e0", 0x00D4_B1E0);
        log_dword("iat-d4b254", 0x00D4_B254);
        log_dword("iat-d4b268", 0x00D4_B268);
        let t = *(0x00D4_B1D8 as *const u32);
        if t != 0 {
            log_bytes("iat-d4b1d8-target", t, 32);
        }
        let t = *(0x00D4_B1E0 as *const u32);
        if t != 0 {
            log_bytes("iat-d4b1e0-target", t, 32);
        }
        flush_log();
        crate::net::dump_net_ring("exitprocess");
        flush_log();
        if REAL_EXIT.is_none() {
            let f = GetProcAddress(
                GetModuleHandleA(b"ntdll.dll\0".as_ptr()),
                b"RtlExitUserProcess\0".as_ptr(),
            );
            if !f.is_null() {
                REAL_EXIT = Some(core::mem::transmute(f));
            }
        }
        if let Some(f) = REAL_EXIT {
            f(code);
        }
        TerminateProcess(GetCurrentProcess(), code);
        loop {
            Sleep(1000);
        }
    }
}

extern "system" {
    fn TerminateProcess(h: HANDLE, code: UINT) -> BOOL;
}

// ------------------------------------------------------------ IAT exit hooks --
// The export-table patch above only catches GetProcAddress callers;
// Audition (and its CRT) call ExitProcess/TerminateProcess/
// RtlExitUserProcess through IAT slots, so patch those slots in the
// importing modules (Audition.exe, kernel32, msvcrt when loaded).
type PfnTerminateProcess = Option<extern "system" fn(HANDLE, UINT) -> BOOL>;
type PfnRtlExitUserProcess = Option<extern "system" fn(UINT)>;
static mut G_REAL_IAT_TERM: PfnTerminateProcess = None;
static mut G_REAL_IAT_RTL_EXIT: PfnRtlExitUserProcess = None;

extern "system" fn hook_terminate_process(h: HANDLE, code: UINT) -> BOOL {
    unsafe {
        let caller = return_address();
        let mut line = [0u8; 160];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  TerminateProcess(h=");
        put_hex(&mut line, &mut p, h as u32);
        put_str(&mut line, &mut p, " code=");
        put_hex(&mut line, &mut p, code);
        put_str(&mut line, &mut p, ") from ");
        put_hex(&mut line, &mut p, caller);
        put_str(&mut line, &mut p, " (IAT hook)\n");
        log_raw(&line[..p]);
        log_bytes("term-site", caller.wrapping_sub(0x40), 0x90);
        log_audition_stack("term-stack");
        flush_log();
        crate::net::dump_net_ring("terminateprocess");
        flush_log();
        if let Some(f) = G_REAL_IAT_TERM {
            return f(h, code);
        }
        TerminateProcess(h, code)
    }
}

extern "system" fn hook_rtl_exit_user_process(code: UINT) {
    unsafe {
        let caller = return_address();
        let mut line = [0u8; 128];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  RtlExitUserProcess(");
        put_hex(&mut line, &mut p, code);
        put_str(&mut line, &mut p, ") from ");
        put_hex(&mut line, &mut p, caller);
        put_str(&mut line, &mut p, " (IAT hook)\n");
        log_raw(&line[..p]);
        log_bytes("rtlexit-site", caller.wrapping_sub(0x40), 0x90);
        log_audition_stack("rtlexit-stack");
        flush_log();
        crate::net::dump_net_ring("rtlexituserprocess");
        flush_log();
        if let Some(f) = G_REAL_IAT_RTL_EXIT {
            f(code);
        }
        loop {
            Sleep(1000);
        }
    }
}

// ------------------------------------------------- wait + thread-exit hooks --
// Diagnose the post-DestroyWindow park: log INFINITE waits entered
// from the game image or dinput8 (the suspected thread join), and
// replace FreeLibraryAndExitThread with a plain ExitThread. The
// real unload path takes the loader lock and runs module detach
// on the exiting thread; observed deadlock shape: dinput thread
// inside FreeLibraryAndExitThread while the game thread waits
// forever to join it. Skipping the unload leaks one module ref
// per cycle (rare) but always lets the join complete.
type PfnWaitSingle = Option<extern "system" fn(HANDLE, DWORD) -> DWORD>;
type PfnWaitMulti =
    Option<extern "system" fn(DWORD, *const HANDLE, BOOL, DWORD) -> DWORD>;
type PfnWaitMultiEx =
    Option<extern "system" fn(DWORD, *const HANDLE, BOOL, DWORD, BOOL) -> DWORD>;
static mut G_REAL_WAIT_SINGLE: PfnWaitSingle = None;
static mut G_REAL_WAIT_MULTI: PfnWaitMulti = None;
static mut G_REAL_WAIT_MULTI_EX: PfnWaitMultiEx = None;
static mut WAIT_LOG_COUNT: u32 = 0;

fn wait_log_worthy(caller: u32) -> bool {
    unsafe {
        if in_client_image(caller) {
            return true;
        }
        static mut DIN8: HMODULE = core::ptr::null_mut();
        static mut DIN8_TRIED: bool = false;
        if !DIN8_TRIED {
            DIN8_TRIED = true;
            DIN8 = GetModuleHandleA(b"dinput8.dll\0".as_ptr());
        }
        if DIN8.is_null() {
            return false;
        }
        let mut md: HMODULE = core::ptr::null_mut();
        GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            caller as *const u8,
            &mut md,
        ) != FALSE
            && md == DIN8
    }
}

fn wait_log_gate(caller: u32, timeout: DWORD) -> bool {
    unsafe {
        if timeout == INFINITE && wait_log_worthy(caller) && WAIT_LOG_COUNT < 200 {
            WAIT_LOG_COUNT += 1;
            true
        } else {
            false
        }
    }
}

extern "system" fn hook_wait_for_single_object_dbg(h: HANDLE, timeout: DWORD) -> DWORD {
    unsafe {
        let caller = return_address();
        let logged = wait_log_gate(caller, timeout);
        if logged {
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WaitForSingleObject INFINITE h=");
            put_hex(&mut line, &mut p, h as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, caller);
            put_str(&mut line, &mut p, " tid=");
            put_hex(&mut line, &mut p, GetCurrentThreadId());
            put_str(&mut line, &mut p, " ENTER\n");
            log_raw(&line[..p]);
        }
        let r = match G_REAL_WAIT_SINGLE {
            Some(f) => f(h, timeout),
            None => 0xFFFF_FFFF,
        };
        if logged {
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WaitForSingleObject EXIT r=");
            put_hex(&mut line, &mut p, r);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        r
    }
}

extern "system" fn hook_wait_for_multiple_objects_dbg(
    count: DWORD,
    handles: *const HANDLE,
    alertable: BOOL,
    timeout: DWORD,
) -> DWORD {
    unsafe {
        let caller = return_address();
        let logged = wait_log_gate(caller, timeout);
        if logged {
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WaitForMultipleObjects INFINITE n=");
            put_hex(&mut line, &mut p, count);
            put_str(&mut line, &mut p, " h0=");
            if !handles.is_null() && IsBadReadPtr(handles as *const c_void, 4) == FALSE {
                put_hex(&mut line, &mut p, *handles as u32);
            }
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, caller);
            put_str(&mut line, &mut p, " tid=");
            put_hex(&mut line, &mut p, GetCurrentThreadId());
            put_str(&mut line, &mut p, " ENTER\n");
            log_raw(&line[..p]);
        }
        let r = match G_REAL_WAIT_MULTI {
            Some(f) => f(count, handles, alertable, timeout),
            None => 0xFFFF_FFFF,
        };
        if logged {
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WaitForMultipleObjects EXIT r=");
            put_hex(&mut line, &mut p, r);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        r
    }
}

extern "system" fn hook_wait_for_multiple_objects_ex_dbg(
    count: DWORD,
    handles: *const HANDLE,
    alertable: BOOL,
    timeout: DWORD,
    _alertable2: BOOL,
) -> DWORD {
    // Signature mirror only; body delegates to the non-Ex logger by
    // re-entering through the saved real Ex entry when present.
    unsafe {
        let caller = return_address();
        let logged = wait_log_gate(caller, timeout);
        if logged {
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WaitForMultipleObjectsEx INFINITE n=");
            put_hex(&mut line, &mut p, count);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, caller);
            put_str(&mut line, &mut p, " tid=");
            put_hex(&mut line, &mut p, GetCurrentThreadId());
            put_str(&mut line, &mut p, " ENTER\n");
            log_raw(&line[..p]);
        }
        let r = match G_REAL_WAIT_MULTI_EX {
            Some(f) => f(count, handles, alertable, timeout, _alertable2),
            None => 0xFFFF_FFFF,
        };
        if logged {
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WaitForMultipleObjectsEx EXIT r=");
            put_hex(&mut line, &mut p, r);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        r
    }
}

type PfnMsgWaitEx =
    Option<extern "system" fn(DWORD, *const HANDLE, DWORD, DWORD, DWORD) -> DWORD>;
type PfnMsgWait =
    Option<extern "system" fn(DWORD, *const HANDLE, BOOL, DWORD, DWORD) -> DWORD>;
static mut G_REAL_MSGWAIT_EX: PfnMsgWaitEx = None;
static mut G_REAL_MSGWAIT: PfnMsgWait = None;

extern "system" fn hook_msg_wait_ex(
    count: DWORD,
    handles: *const HANDLE,
    wake_mask: DWORD,
    timeout: DWORD,
    options: DWORD,
) -> DWORD {
    unsafe {
        let caller = return_address();
        if DI_PUMP_TID == 0 && in_client_image(caller) {
            DI_PUMP_TID = GetCurrentThreadId();
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI pump tid=");
            put_hex(&mut line, &mut p, DI_PUMP_TID);
            put_str(&mut line, &mut p, " learned at MsgWaitForMultipleObjectsEx\n");
            log_raw(&line[..p]);
        }
        let logged = msgwait_gate(caller);
        if logged > 0 {
            let mut extra = [0u8; 96];
            let mut q = 0usize;
            put_str(&mut extra, &mut q, "n=");
            put_hex(&mut extra, &mut q, count);
            put_str(&mut extra, &mut q, " wake=");
            put_hex(&mut extra, &mut q, wake_mask);
            put_str(&mut extra, &mut q, " timeout=");
            put_hex(&mut extra, &mut q, timeout);
            put_str(&mut extra, &mut q, " opts=");
            put_hex(&mut extra, &mut q, options);
            let extra_s = core::str::from_utf8(&extra[..q]).unwrap_or("");
            log_wait_enter("MsgWaitForMultipleObjectsEx", caller, extra_s, logged);
        }
        let r = match G_REAL_MSGWAIT_EX {
            Some(f) => f(count, handles, wake_mask, timeout, options),
            None => 0xFFFF_FFFF,
        };
        if logged > 0 {
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  MsgWaitForMultipleObjectsEx EXIT r=");
            put_hex(&mut line, &mut p, r);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        di_mainthread_focus_check();
        r
    }
}

extern "system" fn hook_msg_wait(
    count: DWORD,
    handles: *const HANDLE,
    wait_all: BOOL,
    wake_mask: DWORD,
    timeout: DWORD,
) -> DWORD {
    unsafe {
        let caller = return_address();
        let logged = msgwait_gate(caller);
        if logged > 0 {
            let mut extra = [0u8; 96];
            let mut q = 0usize;
            put_str(&mut extra, &mut q, "n=");
            put_hex(&mut extra, &mut q, count);
            put_str(&mut extra, &mut q, " timeout=");
            put_hex(&mut extra, &mut q, timeout);
            let extra_s = core::str::from_utf8(&extra[..q]).unwrap_or("");
            log_wait_enter("MsgWaitForMultipleObjects", caller, extra_s, logged);
        }
        let r = match G_REAL_MSGWAIT {
            Some(f) => f(count, handles, wait_all, wake_mask, timeout),
            None => 0xFFFF_FFFF,
        };
        if logged > 0 {
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  MsgWaitForMultipleObjects EXIT r=");
            put_hex(&mut line, &mut p, r);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        r
    }
}

type PfnCreateThread = Option<
    extern "system" fn(
        *const c_void,
        usize,
        *const c_void,
        *mut c_void,
        DWORD,
        *mut DWORD,
    ) -> HANDLE,
>;
static mut G_REAL_CREATE_THREAD: PfnCreateThread = None;
static mut CREATE_THREAD_LOG_COUNT: u32 = 0;

extern "system" fn hook_create_thread_dbg(
    attr: *const c_void,
    stack_size: usize,
    start: *const c_void,
    param: *mut c_void,
    flags: DWORD,
    tid_out: *mut DWORD,
) -> HANDLE {
    unsafe {
        let caller = return_address();
        let r = match G_REAL_CREATE_THREAD {
            Some(f) => f(attr, stack_size, start, param, flags, tid_out),
            None => core::ptr::null_mut(),
        };
        if (in_client_image(caller) || wait_log_worthy(caller)) && CREATE_THREAD_LOG_COUNT < 200 {
            CREATE_THREAD_LOG_COUNT += 1;
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  CreateThread start=");
            put_hex(&mut line, &mut p, start as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, caller);
            put_str(&mut line, &mut p, " tid=");
            put_hex(&mut line, &mut p, GetCurrentThreadId());
            put_str(&mut line, &mut p, " -> h=");
            put_hex(&mut line, &mut p, r as u32);
            if !tid_out.is_null() && IsBadReadPtr(tid_out as *const c_void, 4) == FALSE {
                put_str(&mut line, &mut p, " newtid=");
                put_hex(&mut line, &mut p, *tid_out);
            }
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
            log_ptr_module("ct-start", start as u32);
        }
        r
    }
}

type PfnDI8Create = Option<
    extern "system" fn(HMODULE, DWORD, *const c_void, *mut *mut c_void, *mut c_void) -> i32,
>;
static mut G_REAL_DI8_CREATE: PfnDI8Create = None;
static mut G_REAL_DICREATE_A: PfnDI8Create = None;
static mut G_REAL_DICREATE_W: PfnDI8Create = None;

// ------------------------------------------------------- DI8 reacquire --
// Focus loss unacquires DirectInput devices (exclusive fullscreen:
// one alt-tab away/back permanently kills polled mouse+keyboard
// while the dinput thread stays alive in MsgWait). The game never
// reacquires. We vtable-hook CreateDevice/Acquire/Unacquire/
// Release/SetCooperativeLevel on captured interfaces and run a
// watcher that retries Acquire on captured devices until it
// succeeds again. Slots (dinput.h, A/W identical):
//   IDirectInput8:       CreateDevice=3
//   IDirectInputDevice8: Release=2, Acquire=7, Unacquire=8,
//                        SetCooperativeLevel=13
fn di_reacquire_enabled() -> bool {
    env_default_on(b"AYODANCE_DI_REACQUIRE\0", b"AYODANCE_NO_DI_REACQUIRE\0")
}

static mut MGR_VTS: [(usize, usize); 4] = [(0, 0); 4];
static mut DEV_VTS: [(usize, usize, usize, usize, usize, usize); 8] =
    [(0, 0, 0, 0, 0, 0); 8];
static mut DEV_VT_NEXT: usize = 0;
static mut DEVICES: [(usize, usize, bool, usize, u32); 16] = [(0, 0, false, 0, 0); 16];
static mut DI_GAME_HWND: u32 = 0;
static mut DI_OWNER_TID: u32 = 0;
static mut DI_FLAGS: [(usize, u32); 16] = [(0, 0); 16];
static mut DI_PUMP_TID: u32 = 0;
static mut DI_REACQUIRE_REQ: u32 = 0; // 0=none, 1=focus-regain, 2=verified-lost
static mut DI_REQ_TICK: u32 = 0;
static mut DEV_NEXT: usize = 0;
static mut DI_WATCHER_STARTED: bool = false;
static mut DI_LOG_COUNT: u32 = 0;

fn vtable_of(iface: *mut c_void) -> usize {
    unsafe {
        if iface.is_null() || IsBadReadPtr(iface, 4) != FALSE {
            0
        } else {
            *(iface as *const usize)
        }
    }
}

fn vtable_patch(vt: usize, slot: usize, hook: usize) -> usize {
    unsafe {
        if vt < 0x10000 {
            return 0;
        }
        let entry = (vt + slot * 4) as *mut usize;
        if IsBadReadPtr(entry as *const c_void, 4) != FALSE {
            return 0;
        }
        let orig = *entry;
        if orig == hook {
            return orig;
        }
        let mut old: DWORD = 0;
        if VirtualProtect(entry as *mut c_void, 4, PAGE_READWRITE, &mut old) == FALSE {
            return 0;
        }
        *entry = hook;
        VirtualProtect(entry as *mut c_void, 4, old, &mut old);
        orig
    }
}

fn put_guid(buf: &mut [u8], pos: &mut usize, guid: *const c_void) {
    unsafe {
        put_str(buf, pos, " guid=");
        if guid.is_null() || IsBadReadPtr(guid, 16) != FALSE {
            put_str(buf, pos, "bad");
            return;
        }
        let b = guid as *const u8;
        for i in 0..16 {
            let c = *b.add(i);
            put_byte(buf, pos, b"0123456789ABCDEF"[(c >> 4) as usize]);
            put_byte(buf, pos, b"0123456789ABCDEF"[(c & 15) as usize]);
        }
    }
}

fn dev_vt_lookup(vt: usize) -> Option<(usize, usize, usize, usize, usize)> {
    unsafe {
        for rec in DEV_VTS.iter() {
            if rec.0 == vt && vt != 0 {
                return Some((rec.1, rec.2, rec.3, rec.4, rec.5));
            }
        }
        None
    }
}

fn di_log(line: &[u8], p: usize) {
    unsafe {
        if DI_LOG_COUNT < 400 {
            DI_LOG_COUNT += 1;
            emit(line, p);
        }
    }
}

extern "system" fn hook_di_acquire(this: *mut c_void) -> i32 {
    unsafe {
        let vt = vtable_of(this);
        let orig = dev_vt_lookup(vt).map(|r| r.0).unwrap_or(0);
        if orig == 0 {
            return -2147467259;
        }
        let f: extern "system" fn(*mut c_void) -> i32 = core::mem::transmute(orig);
        let r = f(this);
        for dev in DEVICES.iter_mut() {
            if dev.0 == this as usize {
                dev.2 = r >= 0;
            }
        }
        let mut line = [0u8; 192];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  DI Acquire dev=");
        put_hex(&mut line, &mut p, this as u32);
        put_str(&mut line, &mut p, " hr=");
        put_hex(&mut line, &mut p, r as u32);
        put_str(&mut line, &mut p, " caller=");
        put_hex(&mut line, &mut p, return_address());
        put_str(&mut line, &mut p, "\n");
        di_log(&line, p);
        r
    }
}

extern "system" fn hook_di_unacquire(this: *mut c_void) -> i32 {
    unsafe {
        let vt = vtable_of(this);
        let orig = dev_vt_lookup(vt).map(|r| r.1).unwrap_or(0);
        if orig == 0 {
            return -2147467259;
        }
        let f: extern "system" fn(*mut c_void) -> i32 = core::mem::transmute(orig);
        let r = f(this);
        // reset-unpin: release-path Unacquire callers (never the
        // per-frame loss-loop callers) open the unpin window; the
        // held ref is taken inside reset_unpin_open (d3d.rs).
        {
            let caller = return_address();
            if (caller == 0x009C_5AF0 || caller == 0x009C_5B06)
                && crate::d3d::pin_mode() == 3
            {
                crate::d3d::reset_unpin_open(caller);
            }
        }
        // Log only real transitions: the game calls Unacquire per
        // frame while a device is lost (hundreds of S_FALSE calls).
        let mut was = false;
        for dev in DEVICES.iter_mut() {
            if dev.0 == this as usize {
                was = dev.2;
                dev.2 = false;
            }
        }
        if was {
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI Unacquire dev=");
            put_hex(&mut line, &mut p, this as u32);
            put_str(&mut line, &mut p, " hr=");
            put_hex(&mut line, &mut p, r as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, return_address());
            put_str(&mut line, &mut p, "\n");
            di_log(&line, p);
        }
        r
    }
}

extern "system" fn hook_di_release(this: *mut c_void) -> u32 {
    unsafe {
        let vt = vtable_of(this);
        let orig = dev_vt_lookup(vt).map(|r| r.2).unwrap_or(0);
        // Clear the capture BEFORE the real Release can free the
        // object, so the watcher never calls into freed memory.
        for dev in DEVICES.iter_mut() {
            if dev.0 == this as usize {
                dev.0 = 0;
                dev.1 = 0;
                dev.2 = false;
                dev.3 = 0;
                dev.4 = 0;
            }
        }
        if orig == 0 {
            return 0;
        }
        let f: extern "system" fn(*mut c_void) -> u32 = core::mem::transmute(orig);
        f(this)
    }
}

extern "system" fn hook_di_getstate(this: *mut c_void, cb: u32, buf: *mut c_void) -> i32 {
    unsafe {
        let vt = vtable_of(this);
        let orig = dev_vt_lookup(vt).map(|r| r.4).unwrap_or(0);
        if orig == 0 {
            return -2147467259;
        }
        let f: extern "system" fn(*mut c_void, u32, *mut c_void) -> i32 =
            core::mem::transmute(orig);
        let r = f(this, cb, buf);
        if r < 0 {
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI GetDeviceState dev=");
            put_hex(&mut line, &mut p, this as u32);
            put_str(&mut line, &mut p, " cb=");
            put_hex(&mut line, &mut p, cb);
            put_str(&mut line, &mut p, " hr=");
            put_hex(&mut line, &mut p, r as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, return_address());
            put_str(&mut line, &mut p, "\n");
            di_log(&line, p);
        }
        r
    }
}

extern "system" fn hook_di_setcoop(this: *mut c_void, hwnd: HWND, flags: DWORD) -> i32 {
    unsafe {
        if !hwnd.is_null() {
            DI_GAME_HWND = hwnd as u32;
        }
        if DI_OWNER_TID == 0 {
            DI_OWNER_TID = GetCurrentThreadId();
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DI owner tid=");
            put_hex(&mut line, &mut p, DI_OWNER_TID);
            put_str(&mut line, &mut p, " captured at SetCooperativeLevel\n");
            log_raw(&line[..p]);
        }
        {
            let mut set = false;
            for slot in DI_FLAGS.iter_mut() {
                if slot.0 == this as usize {
                    slot.1 = flags;
                    set = true;
                    break;
                }
            }
            if !set {
                for slot in DI_FLAGS.iter_mut() {
                    if slot.0 == 0 {
                        slot.0 = this as usize;
                        slot.1 = flags;
                        break;
                    }
                }
            }
        }
        let vt = vtable_of(this);
        let orig = dev_vt_lookup(vt).map(|r| r.3).unwrap_or(0);
        if orig == 0 {
            return -2147467259;
        }
        let f: extern "system" fn(*mut c_void, HWND, DWORD) -> i32 =
            core::mem::transmute(orig);
        let r = f(this, hwnd, flags);
        let mut line = [0u8; 224];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  DI SetCooperativeLevel dev=");
        put_hex(&mut line, &mut p, this as u32);
        put_str(&mut line, &mut p, " hwnd=");
        put_hex(&mut line, &mut p, hwnd as u32);
        put_str(&mut line, &mut p, " flags=");
        put_hex(&mut line, &mut p, flags);
        put_str(&mut line, &mut p, " hr=");
        put_hex(&mut line, &mut p, r as u32);
        put_str(&mut line, &mut p, "\n");
        di_log(&line, p);
        r
    }
}

fn hook_device_vtable(dev: *mut c_void) {
    unsafe {
        let vt = vtable_of(dev);
        if vt == 0 || dev_vt_lookup(vt).is_some() {
            return;
        }
        let oa = vtable_patch(vt, 7, hook_di_acquire as *const () as usize);
        let ou = vtable_patch(vt, 8, hook_di_unacquire as *const () as usize);
        let orl = vtable_patch(vt, 2, hook_di_release as *const () as usize);
        let osc = vtable_patch(vt, 13, hook_di_setcoop as *const () as usize);
        let og = vtable_patch(vt, 9, hook_di_getstate as *const () as usize);
        let i = DEV_VT_NEXT % 8;
        DEV_VT_NEXT += 1;
        DEV_VTS[i] = (vt, oa, ou, orl, osc, og);
        let mut line = [0u8; 224];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  DI device vtable hooked vt=");
        put_hex(&mut line, &mut p, vt as u32);
        put_str(&mut line, &mut p, " acquire=");
        put_hex(&mut line, &mut p, oa as u32);
        put_str(&mut line, &mut p, "\n");
        log_raw(&line[..p]);
    }
}

fn register_di_device(dev: *mut c_void, cb: u32) {
    unsafe {
        let vt = vtable_of(dev);
        let oa = dev_vt_lookup(vt).map(|r| r.0).unwrap_or(0);
        let og = dev_vt_lookup(vt).map(|r| r.4).unwrap_or(0);
        for slot in DEVICES.iter_mut() {
            if slot.0 == dev as usize {
                slot.1 = oa;
                slot.3 = og;
                slot.4 = cb;
                return;
            }
        }
        for slot in DEVICES.iter_mut() {
            if slot.0 == 0 {
                slot.0 = dev as usize;
                slot.1 = oa;
                slot.2 = false;
                slot.3 = og;
                slot.4 = cb;
                start_di_watcher();
                return;
            }
        }
        let i = DEV_NEXT % 16;
        DEV_NEXT += 1;
        DEVICES[i] = (dev as usize, oa, false, og, cb);
        start_di_watcher();
    }
}

fn start_di_watcher() {
    unsafe {
        if DI_WATCHER_STARTED || !di_reacquire_enabled() {
            return;
        }
        DI_WATCHER_STARTED = true;
        CreateThread(
            core::ptr::null(),
            0,
            Some(di_watcher_thread),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        log_str("AYODANCE_SHIM  DI reacquire watcher started\n");
    }
}

extern "system" fn di_watcher_thread(_lp: LPVOID) -> DWORD {
    // v9: monitor + latch, NEVER Acquire from this thread.
    // Verify real state via GetDeviceState (slot 9) with the
    // EXACT per-device cbData and watch GetForegroundWindow vs
    // the SetCooperativeLevel hwnd. The latch is consumed only
    // on the game main thread (di_mainthread_focus_check in the
    // message hooks); the old >2s watcher fallback stole the
    // latch and its foreign-thread Acquire got E_ACCESSDENIED
    // (soaks #12/#14), so it is gone - past 8500ms we only warn.
    unsafe {
        let mut was_focused = true;
        let mut focus_init = false;
        let mut wake_warned = false;
        loop {
            Sleep(500);
            if DI_REACQUIRE_REQ != 0 {
                if !wake_warned && GetTickCount().wrapping_sub(DI_REQ_TICK) > 8500 {
                    wake_warned = true;
                    log_str("AYODANCE_SHIM  DI latch unconsumed after 8500ms (main thread not returning?)\n");
                    flush_log();
                }
            } else {
                wake_warned = false;
            }
            let gh = DI_GAME_HWND;
            let focused = gh != 0 && GetForegroundWindow() as u32 == gh;
            if !focus_init {
                was_focused = focused;
                focus_init = true;
            } else if focused && !was_focused {
                let mut line = [0u8; 128];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  DI focus regained gh=");
                put_hex(&mut line, &mut p, gh);
                put_str(&mut line, &mut p, "\n");
                log_raw(&line[..p]);
                flush_log();
                // v5: latch + one SetForegroundWindow attempt. The
                // main-thread hooks consume the latch on their next
                // return and run the cycle there; if unconsumed for
                // >2s this watcher falls back (logged either way).
                let sfr = SetForegroundWindow(gh as *mut c_void);
                if DI_REACQUIRE_REQ == 0 {
                    DI_REACQUIRE_REQ = 1;
                    DI_REQ_TICK = GetTickCount();
                }
                let mut line = [0u8; 192];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  DI watcher SetForegroundWindow r=");
                put_hex(&mut line, &mut p, sfr as u32);
                put_str(&mut line, &mut p, " latch=1 (focus-regain)\n");
                log_raw(&line[..p]);
                flush_log();
            } else if !focused && was_focused && gh != 0 {
                let mut line = [0u8; 128];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  DI focus lost fg=");
                put_hex(&mut line, &mut p, GetForegroundWindow() as u32);
                put_str(&mut line, &mut p, "\n");
                log_raw(&line[..p]);
            }
            was_focused = focused;
            for i in 0..16 {
                let (iface, orig_acq, _was_flag, orig_gs, cb) = DEVICES[i];
                if iface == 0 || orig_acq == 0 {
                    continue;
                }
                let fa: extern "system" fn(*mut c_void) -> i32 =
                    core::mem::transmute(orig_acq);
                let cbv = if cb == 0 { 256 } else { cb };
                let check_state = |orig_gs: usize, iface: usize| -> i32 {
                    if orig_gs == 0 {
                        return 0;
                    }
                    let fgs: extern "system" fn(*mut c_void, u32, *mut c_void) -> i32 =
                        core::mem::transmute(orig_gs);
                    let mut buf = [0u8; 512];
                    fgs(iface as *mut c_void, cbv, buf.as_mut_ptr() as *mut c_void)
                };
                let mut hr_state = check_state(orig_gs, iface);
                if DEVICES[i].0 != iface {
                    continue; // released+recaptured meanwhile
                }
                if hr_state >= 0 {
                    if !DEVICES[i].2 {
                        DEVICES[i].2 = true;
                        let mut line = [0u8; 160];
                        let mut p = 0usize;
                        put_str(&mut line, &mut p, "AYODANCE_SHIM  DI verified-acquired dev=");
                        put_hex(&mut line, &mut p, iface as u32);
                        put_str(&mut line, &mut p, " hr=");
                        put_hex(&mut line, &mut p, hr_state as u32);
                        put_str(&mut line, &mut p, "\n");
                        log_raw(&line[..p]);
                    }
                    continue;
                }
                // Verified lost now.
                let was = DEVICES[i].2;
                DEVICES[i].2 = false;
                if was {
                    let mut line = [0u8; 160];
                    let mut p = 0usize;
                    put_str(&mut line, &mut p, "AYODANCE_SHIM  DI verified-lost dev=");
                    put_hex(&mut line, &mut p, iface as u32);
                    put_str(&mut line, &mut p, " hr=");
                    put_hex(&mut line, &mut p, hr_state as u32);
                    put_str(&mut line, &mut p, "\n");
                    log_raw(&line[..p]);
                    if DI_REACQUIRE_REQ == 0 {
                        DI_REACQUIRE_REQ = 2;
                        DI_REQ_TICK = GetTickCount();
                    }
                }
                // v4: monitor-only. Reacquire is driven from the
                // game main thread (di_mainthread_focus_check in
                // the GetMessageW/PeekMessageW/MsgWait hooks);
                // background-thread Acquire proved ineffective.
                let _ = orig_acq;
            }
        }
    }
}

extern "system" fn hook_di8_create_device(
    this: *mut c_void,
    rguid: *const c_void,
    out: *mut *mut c_void,
    unk: *mut c_void,
) -> i32 {
    unsafe {
        let vt = vtable_of(this);
        let mut orig = 0usize;
        for rec in MGR_VTS.iter() {
            if rec.0 == vt && vt != 0 {
                orig = rec.1;
            }
        }
        let r = if orig != 0 {
            let f: extern "system" fn(
                *mut c_void,
                *const c_void,
                *mut *mut c_void,
                *mut c_void,
            ) -> i32 = core::mem::transmute(orig);
            f(this, rguid, out, unk)
        } else {
            -2147467259
        };
        let mut line = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  DI CreateDevice mgr=");
        put_hex(&mut line, &mut p, this as u32);
        put_str(&mut line, &mut p, " hr=");
        put_hex(&mut line, &mut p, r as u32);
        put_guid(&mut line, &mut p, rguid);
        if r >= 0 && !out.is_null() && IsBadReadPtr(out as *const c_void, 4) == FALSE {
            put_str(&mut line, &mut p, " dev=");
            put_hex(&mut line, &mut p, *out as u32);
        }
        put_str(&mut line, &mut p, "\n");
        log_raw(&line[..p]);
        if r >= 0 && !out.is_null() && IsBadReadPtr(out as *const c_void, 4) == FALSE {
            let dev = *out;
            if !dev.is_null() {
                // GetDeviceState buffer size is exact-match in Wine:
                // SysMouse uses DIMOUSESTATE (16B), keyboard 256B.
                let cb = if rguid.is_null() || IsBadReadPtr(rguid, 4) != FALSE {
                    256
                } else {
                    match *(rguid as *const u32) {
                        0x6F1D_2B60 | 0x6F1D_2B80 | 0x6F1D_2B81 => 16,
                        _ => 256,
                    }
                };
                hook_device_vtable(dev);
                register_di_device(dev, cb);
            }
        }
        r
    }
}

extern "system" fn hook_di8_create(
    inst: HMODULE,
    ver: DWORD,
    riid: *const c_void,
    out: *mut *mut c_void,
    unk: *mut c_void,
) -> i32 {
    unsafe {
        let caller = return_address();
        let r = match G_REAL_DI8_CREATE {
            Some(f) => f(inst, ver, riid, out, unk),
            None => -2147467259,
        };
        let mut line = [0u8; 224];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  DirectInput8Create caller=");
        put_hex(&mut line, &mut p, caller);
        put_str(&mut line, &mut p, " tid=");
        put_hex(&mut line, &mut p, GetCurrentThreadId());
        put_str(&mut line, &mut p, " hr=");
        put_hex(&mut line, &mut p, r as u32);
        put_guid(&mut line, &mut p, riid);
        if !out.is_null() && IsBadReadPtr(out as *const c_void, 4) == FALSE {
            put_str(&mut line, &mut p, " ifc=");
            put_hex(&mut line, &mut p, *out as u32);
        }
        put_str(&mut line, &mut p, "\n");
        log_raw(&line[..p]);
        if r >= 0
            && !out.is_null()
            && IsBadReadPtr(out as *const c_void, 4) == FALSE
            && di_reacquire_enabled()
        {
            let mgr = *out;
            let mvt = vtable_of(mgr);
            if mvt != 0 && !MGR_VTS.iter().any(|rec| rec.0 == mvt) {
                let oc = vtable_patch(mvt, 3, hook_di8_create_device as *const () as usize);
                for rec in MGR_VTS.iter_mut() {
                    if rec.0 == 0 {
                        rec.0 = mvt;
                        rec.1 = oc;
                        break;
                    }
                }
                let mut l2 = [0u8; 192];
                let mut q = 0usize;
                put_str(&mut l2, &mut q, "AYODANCE_SHIM  DI manager vtable hooked vt=");
                put_hex(&mut l2, &mut q, mvt as u32);
                put_str(&mut l2, &mut q, " createorig=");
                put_hex(&mut l2, &mut q, oc as u32);
                put_str(&mut l2, &mut q, "\n");
                log_raw(&l2[..q]);
            }
        }
        r
    }
}

pub fn install_dinput_hooks() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        let d = GetModuleHandleA(b"dinput8.dll\0".as_ptr());
        if d.is_null() {
            return;
        }
        DONE = true;
        let t = make_trampoline_var(GetProcAddress(d, b"DirectInput8Create\0".as_ptr()));
        if !t.is_null() {
            G_REAL_DI8_CREATE = Some(core::mem::transmute(t));
            patch_export(d, b"DirectInput8Create\0", hook_di8_create as *const () as usize as *const c_void);
        }
        let t = make_trampoline_var(GetProcAddress(d, b"DirectInputCreateA\0".as_ptr()));
        if !t.is_null() {
            G_REAL_DICREATE_A = Some(core::mem::transmute(t));
        }
        let t = make_trampoline_var(GetProcAddress(d, b"DirectInputCreateW\0".as_ptr()));
        if !t.is_null() {
            G_REAL_DICREATE_W = Some(core::mem::transmute(t));
        }
    }
}

extern "system" fn hook_free_library_and_exit_thread(m: HMODULE, code: UINT) {
    unsafe {
        let caller = return_address();
        let mut line = [0u8; 192];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  FreeLibraryAndExitThread(mod=");
        put_hex(&mut line, &mut p, m as u32);
        put_str(&mut line, &mut p, " code=");
        put_hex(&mut line, &mut p, code);
        put_str(&mut line, &mut p, ") from ");
        put_hex(&mut line, &mut p, caller);
        put_str(&mut line, &mut p, " tid=");
        put_hex(&mut line, &mut p, GetCurrentThreadId());
        put_str(&mut line, &mut p, " REPLACED with ExitThread\n");
        log_raw(&line[..p]);
        log_ptr_module("freelibexit-mod", m as u32);
        log_bytes("freelibexit-site", caller.wrapping_sub(0x40), 0x90);
        flush_log();
        crate::net::dump_net_ring("freelibexit");
        flush_log();
        ExitThread(code);
        loop {
            Sleep(1000);
        }
    }
}

pub fn install_wait_and_exitthread_hooks() {
    unsafe {
        let k = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        if k.is_null() {
            return;
        }
        let t = make_trampoline_var(GetProcAddress(k, b"WaitForSingleObject\0".as_ptr()));
        if !t.is_null() {
            G_REAL_WAIT_SINGLE = Some(core::mem::transmute(t));
            patch_export(k, b"WaitForSingleObject\0", hook_wait_for_single_object_dbg as *const () as usize as *const c_void);
        }
        let t = make_trampoline_var(GetProcAddress(k, b"WaitForMultipleObjects\0".as_ptr()));
        if !t.is_null() {
            G_REAL_WAIT_MULTI = Some(core::mem::transmute(t));
            patch_export(k, b"WaitForMultipleObjects\0", hook_wait_for_multiple_objects_dbg as *const () as usize as *const c_void);
        }
        let t = make_trampoline_var(GetProcAddress(k, b"WaitForMultipleObjectsEx\0".as_ptr()));
        if !t.is_null() {
            G_REAL_WAIT_MULTI_EX = Some(core::mem::transmute(t));
            patch_export(k, b"WaitForMultipleObjectsEx\0", hook_wait_for_multiple_objects_ex_dbg as *const () as usize as *const c_void);
        }
        let t = make_trampoline_var(GetProcAddress(k, b"FreeLibraryAndExitThread\0".as_ptr()));
        if !t.is_null() {
            patch_export(k, b"FreeLibraryAndExitThread\0", hook_free_library_and_exit_thread as *const () as usize as *const c_void);
        }
        let t = make_trampoline_var(GetProcAddress(k, b"CreateThread\0".as_ptr()));
        if !t.is_null() {
            G_REAL_CREATE_THREAD = Some(core::mem::transmute(t));
            patch_export(k, b"CreateThread\0", hook_create_thread_dbg as *const () as usize as *const c_void);
        }
        let u = GetModuleHandleA(b"user32.dll\0".as_ptr());
        if !u.is_null() {
            let t = make_trampoline_var(GetProcAddress(u, b"MsgWaitForMultipleObjectsEx\0".as_ptr()));
            if !t.is_null() {
                G_REAL_MSGWAIT_EX = Some(core::mem::transmute(t));
                patch_export(u, b"MsgWaitForMultipleObjectsEx\0", hook_msg_wait_ex as *const () as usize as *const c_void);
            }
            let t = make_trampoline_var(GetProcAddress(u, b"MsgWaitForMultipleObjects\0".as_ptr()));
            if !t.is_null() {
                G_REAL_MSGWAIT = Some(core::mem::transmute(t));
                patch_export(u, b"MsgWaitForMultipleObjects\0", hook_msg_wait as *const () as usize as *const c_void);
            }
        }
        install_dinput_hooks();
    }
}

fn cstr_eq_i(s: *const u8, target: &[u8]) -> bool {
    unsafe {
        for i in 0..520usize {
            let a = *s.add(i);
            let b = target.get(i).copied().unwrap_or(0);
            let al = if (b'A'..=b'Z').contains(&a) { a + 32 } else { a };
            if al != b {
                return false;
            }
            if a == 0 {
                return true;
            }
        }
        false
    }
}

static mut IAT_DIAG_TABLE: [(u32, u32); 8] = [(0, 0); 8];
static mut IAT_DIAG_NEXT: usize = 0;
fn iat_diag_allowed(base: u32) -> bool {
    unsafe {
        for s in IAT_DIAG_TABLE.iter_mut() {
            if s.0 == base {
                s.1 += 1;
                return s.1 <= 2;
            }
        }
        let i = IAT_DIAG_NEXT % 8;
        IAT_DIAG_NEXT += 1;
        IAT_DIAG_TABLE[i] = (base, 1);
        true
    }
}

fn iat_patch_module(base: u32, label: &str) -> u32 {
    unsafe {
        let diag = iat_diag_allowed(base);
        if base < 0x10000 || IsBadReadPtr(base as *const c_void, 0x40) != FALSE {
            if diag {
                log_str("AYODANCE_SHIM  IAT scan: base unreadable\n");
            }
            return 0;
        }
        if *(base as *const u16) != 0x5A4D {
            return 0;
        }
        let e_lfanew = *(base.wrapping_add(0x3C) as *const i32);
        if e_lfanew <= 0 || e_lfanew > 0x1000 {
            return 0;
        }
        let nt = base.wrapping_add(e_lfanew as u32);
        if *(nt as *const u32) != 0x0000_4550 {
            return 0;
        }
        let size_opt = *(nt.wrapping_add(20) as *const u16) as u32;
        let opt = nt.wrapping_add(24);
        let magic = *(opt as *const u16);
        let dd = if magic == 0x10B {
            opt.wrapping_add(96)
        } else if magic == 0x20B {
            opt.wrapping_add(112)
        } else {
            return 0;
        };
        let _ = size_opt;
        let imp_rva = *(dd.wrapping_add(8) as *const u32);
        if diag {
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  IAT scan ");
            put_str(&mut line, &mut p, label);
            put_str(&mut line, &mut p, " base=");
            put_hex(&mut line, &mut p, base);
            put_str(&mut line, &mut p, " magic=");
            put_hex(&mut line, &mut p, magic as u32);
            put_str(&mut line, &mut p, " imp_rva=");
            put_hex(&mut line, &mut p, imp_rva);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        if imp_rva == 0 {
            return 0;
        }
        let mut patched = 0u32;
        let mut dn = 0u32;
        let mut desc = base.wrapping_add(imp_rva);
        for _ in 0..256 {
            let oft = *(desc as *const u32);
            let ft = *(desc.wrapping_add(12) as *const u32);
            let name_rva = *(desc.wrapping_add(16) as *const u32);
            desc = desc.wrapping_add(20);
            if oft == 0 && ft == 0 && name_rva == 0 {
                break;
            }
            if name_rva == 0 || ft == 0 {
                continue;
            }
            let dllname = base.wrapping_add(name_rva) as *const u8;
            if IsBadReadPtr(dllname as *const c_void, 8) != FALSE {
                continue;
            }
            if diag && dn < 5 {
                dn += 1;
                let mut line = [0u8; 128];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  IAT desc dll=");
                let mut k = 0usize;
                while k < 48 {
                    let c = *dllname.add(k);
                    if c == 0 {
                        break;
                    }
                    put_byte(&mut line, &mut p, c);
                    k += 1;
                }
                put_str(&mut line, &mut p, "\n");
                log_raw(&line[..p]);
            }
            let is_k32 = cstr_eq_i(dllname, b"kernel32.dll");
            let is_ntdll = cstr_eq_i(dllname, b"ntdll.dll");
            if !is_k32 && !is_ntdll {
                continue;
            }
            let int_base = base.wrapping_add(if oft != 0 { oft } else { ft });
            let iat_base = base.wrapping_add(ft);
            let mut j = 0u32;
            loop {
                let orig = *((int_base.wrapping_add(j * 4)) as *const u32);
                if orig == 0 {
                    break;
                }
                let slot = iat_base.wrapping_add(j * 4);
                j += 1;
                if j > 4096 {
                    break;
                }
                if orig & 0x8000_0000 != 0 {
                    continue;
                }
                let fname = base.wrapping_add(orig.wrapping_add(2)) as *const u8;
                if IsBadReadPtr(fname as *const c_void, 8) != FALSE {
                    continue;
                }
                let (hook, kind): (usize, u32) =
                    if is_k32 && cstr_eq_i(fname, b"ExitProcess") {
                        (hook_exit_process as *const () as usize, 0)
                    } else if is_k32 && cstr_eq_i(fname, b"TerminateProcess") {
                        (hook_terminate_process as *const () as usize, 1)
                    } else if is_ntdll && cstr_eq_i(fname, b"RtlExitUserProcess") {
                        (hook_rtl_exit_user_process as *const () as usize, 2)
                    } else {
                        continue;
                    };
                let was = *(slot as *const usize);
                if was == hook {
                    continue;
                }
                let mut old: DWORD = 0;
                if VirtualProtect(slot as *mut c_void, 4, PAGE_READWRITE, &mut old) == FALSE {
                    continue;
                }
                *(slot as *mut usize) = hook;
                VirtualProtect(slot as *mut c_void, 4, old, &mut old);
                if kind == 1 && G_REAL_IAT_TERM.is_none() {
                    G_REAL_IAT_TERM = Some(core::mem::transmute::<
                        usize,
                        extern "system" fn(HANDLE, UINT) -> BOOL,
                    >(was));
                }
                if kind == 2 && G_REAL_IAT_RTL_EXIT.is_none() {
                    G_REAL_IAT_RTL_EXIT =
                        Some(core::mem::transmute::<usize, extern "system" fn(UINT)>(was));
                }
                let mut line = [0u8; 224];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  IAT patched ");
                put_str(&mut line, &mut p, if is_k32 { "kernel32" } else { "ntdll" });
                put_byte(&mut line, &mut p, b'!');
                if kind == 0 {
                    put_str(&mut line, &mut p, "ExitProcess");
                } else if kind == 1 {
                    put_str(&mut line, &mut p, "TerminateProcess");
                } else {
                    put_str(&mut line, &mut p, "RtlExitUserProcess");
                }
                put_str(&mut line, &mut p, " in ");
                put_str(&mut line, &mut p, label);
                put_str(&mut line, &mut p, " slot=");
                put_hex(&mut line, &mut p, slot);
                put_str(&mut line, &mut p, " was=");
                put_hex(&mut line, &mut p, was as u32);
                put_str(&mut line, &mut p, "\n");
                log_raw(&line[..p]);
                patched += 1;
            }
        }
        if diag {
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  IAT scan ");
            put_str(&mut line, &mut p, label);
            put_str(&mut line, &mut p, " patched=");
            put_hex(&mut line, &mut p, patched);
            put_str(&mut line, &mut p, "\n");
            log_raw(&line[..p]);
        }
        patched
    }
}

/// Patch exit-function IAT slots in the main exe, kernel32, and
/// msvcrt (when loaded). Idempotent; safe to re-call from poll
/// loops and the heartbeat path in case Themida's unpack rewrites
/// the IAT after our first pass.
pub fn install_exit_iat_hooks() {
    unsafe {
        let exe = GetModuleHandleA(core::ptr::null()) as u32;
        if exe != 0 {
            iat_patch_module(exe, "Audition.exe");
        }
        let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr()) as u32;
        if k32 != 0 {
            iat_patch_module(k32, "kernel32.dll");
        }
        let msvcrt = GetModuleHandleA(b"msvcrt.dll\0".as_ptr()) as u32;
        if msvcrt != 0 {
            iat_patch_module(msvcrt, "msvcrt.dll");
        }
    }
}

// ------------------------------------------------------------ message box --
#[export_name = "g_box_rsp"]
pub static mut G_BOX_RSP: u32 = 0;

core::arch::global_asm!(
    ".text",
    ".globl _MsgBoxAThunk",
    "_MsgBoxAThunk:",
    "    movl %esp, _g_box_rsp",
    "    call _MsgBoxAC",
    "    ret $16",
    options(att_syntax),
);

extern "C" {
    fn MsgBoxAThunk();
}

#[no_mangle]
pub extern "cdecl" fn MsgBoxAC(
    _hwnd: HWND,
    text: LPCSTR,
    caption: LPCSTR,
    _typ: UINT,
) -> i32 {
    unsafe {
        let last_error = GetLastError();
        let mut line = [0u8; 512];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  MessageBoxA title=");
        if !caption.is_null() {
            let mut k = 0usize;
            loop {
                let c = *caption.add(k);
                if c == 0 || p >= 200 {
                    break;
                }
                put_byte(&mut line, &mut p, c);
                k += 1;
            }
        }
        put_str(&mut line, &mut p, " text=");
        if !text.is_null() {
            let mut k = 0usize;
            loop {
                let c = *text.add(k);
                if c == 0 || p >= line.len() - 4 {
                    break;
                }
                put_byte(&mut line, &mut p, c);
                k += 1;
            }
        }
        emit(&line, p);
        let caller = G_BOX_RSP;
        let mut cbuf = [0u8; 64];
        let mut q = 0usize;
        put_str(&mut cbuf, &mut q, "AYODANCE_SHIM  msgboxA caller=");
        put_hex(&mut cbuf, &mut q, caller);
        emit(&cbuf, q);
        log_bytes("msgboxA-code", caller.wrapping_sub(0x30), 0x90);
        log_game_frames("game-frames");
        log_bytes("str-fmt", 0x0115_C8E8, 64);
        log_bytes("str-txt", 0x0115_C9B0, 64);
        log_bytes("str-b10", 0x0115_CB10, 64);
        log_dword("xigncode-init-result", 0x03D0_2510);
        log_dword("g64-sysenter-ptr", 0x03C4_EC64);
        dump_box_sites(caller);
        let mut ebuf = [0u8; 96];
        let mut eq = 0usize;
        put_str(&mut ebuf, &mut eq, "AYODANCE_SHIM  GetLastError at box=");
        put_hex(&mut ebuf, &mut eq, last_error);
        emit(&ebuf, eq);
        start_window_watch();
        redirect_box_return(G_BOX_RSP, caller);
        watch_cell("msgboxA");
        1
    }
}

extern "system" fn hook_message_box_w(
    _hwnd: HWND,
    text: LPCWSTR,
    caption: LPCWSTR,
    _typ: UINT,
) -> i32 {
    unsafe {
        let mut line = [0u8; 512];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  MessageBoxW title=");
        if !caption.is_null() {
            let mut k = 0usize;
            loop {
                let c = *caption.add(k);
                if c == 0 || p >= 200 {
                    break;
                }
                put_byte(&mut line, &mut p, c as u8);
                k += 1;
            }
        }
        put_str(&mut line, &mut p, " text=");
        if !text.is_null() {
            let mut k = 0usize;
            loop {
                let c = *text.add(k);
                if c == 0 || p >= line.len() - 4 {
                    break;
                }
                put_byte(&mut line, &mut p, c as u8);
                k += 1;
            }
        }
        emit(&line, p);
        watch_cell("msgboxW");
        1
    }
}

pub fn install_all(hinst: HMODULE) {
    unsafe {
        let _ = hinst;
        let u = GetModuleHandleA(b"user32.dll\0".as_ptr());
        patch_export(u, b"MessageBoxA\0", MsgBoxAThunk as *const () as usize as *const c_void);
        patch_export(u, b"MessageBoxW\0", hook_message_box_w as *const () as usize as *const c_void);
        let k = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        patch_export(k, b"ExitProcess\0", hook_exit_process as *const () as usize as *const c_void);
        install_exit_iat_hooks();
        install_wait_and_exitthread_hooks();
        crate::d3d::install_device_decref_hook();
        crate::d3d::install_light_stubs();
        crate::d3d::install_buffer_guard();
        install_quit_hooks();
        crate::xign::install_fake_xign();
        crate::xign::install_xign_file_hooks();
        crate::net::install_connect_shim();
        crate::net::install_net_log_shim();
        crate::d3d::install_d3dx_unwrap();
        crate::d3d::install_trace_hooks();
    }
}
