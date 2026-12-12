// SPDX-License-Identifier: LGPL-2.1-or-later
//! XIGNCODE/xem layer: file & SCM tracing/faking, Nt* tracing, xem
//! resolver/entry detours (source-patch, opt-in), and the fake-session
//! machinery that lets login proceed under Wine. Port of the C++ sections.

use crate::ffi::*;
use crate::hooks::{in_client_image, install_5940_stub, return_address};
use crate::log::*;
use crate::util::*;
use core::ffi::c_void;

// ------------------------------------------------------------ file / SCM --
type PfnCreateFileA = Option<
    extern "system" fn(LPCSTR, DWORD, DWORD, *mut c_void, DWORD, DWORD, HANDLE) -> HANDLE,
>;
type PfnCreateFileW = Option<
    extern "system" fn(LPCWSTR, DWORD, DWORD, *mut c_void, DWORD, DWORD, HANDLE) -> HANDLE,
>;
type PfnDeviceIoControl = Option<
    extern "system" fn(HANDLE, DWORD, *mut c_void, DWORD, *mut c_void, DWORD, *mut DWORD, *mut c_void) -> BOOL,
>;
type PfnOpenSCManagerA = Option<extern "system" fn(LPCSTR, LPCSTR, DWORD) -> *mut c_void>;
type PfnCreateServiceA = Option<
    extern "system" fn(
        *mut c_void,
        LPCSTR,
        LPCSTR,
        DWORD,
        DWORD,
        DWORD,
        DWORD,
        LPCSTR,
        LPCSTR,
        *mut DWORD,
        LPCSTR,
        LPCSTR,
        LPCSTR,
    ) -> *mut c_void,
>;
type PfnStartServiceA = Option<extern "system" fn(*mut c_void, DWORD, *mut LPCSTR) -> BOOL>;
type PfnOpenServiceA = Option<extern "system" fn(*mut c_void, LPCSTR, DWORD) -> *mut c_void>;
type PfnVirtualAllocFn = Option<extern "system" fn(LPVOID, SIZE_T, DWORD, DWORD) -> LPVOID>;

static mut G_REAL_CREATE_FILE_A: PfnCreateFileA = None;
static mut G_REAL_CREATE_FILE_W: PfnCreateFileW = None;
static mut G_REAL_DEVICE_IO: PfnDeviceIoControl = None;
static mut G_REAL_OPEN_SCM: PfnOpenSCManagerA = None;
static mut G_REAL_CREATE_SVC: PfnCreateServiceA = None;
static mut G_REAL_START_SVC: PfnStartServiceA = None;
static mut G_REAL_OPEN_SVC: PfnOpenServiceA = None;
static mut G_FAKE_SC_HANDLE: *mut c_void = core::ptr::null_mut();
static mut G_FILE_LOGGED: u32 = 0;
static mut G_REAL_VIRTUAL_ALLOC: PfnVirtualAllocFn = None;
static mut G_VALLOC_LOGGED: u32 = 0;
static mut G_XEM_DUMPED: bool = false;

fn fake_sc_handle() -> *mut c_void {
    unsafe {
        if G_FAKE_SC_HANDLE.is_null() {
            G_FAKE_SC_HANDLE = VirtualAlloc(
                core::ptr::null_mut(),
                64,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
        }
        G_FAKE_SC_HANDLE
    }
}

fn fake_scm_enabled() -> bool {
    static mut ENABLED: i32 = -1;
    unsafe {
        if ENABLED < 0 {
            ENABLED = if env_flag(b"AYODANCE_FAKE_SCM\0") { 1 } else { 0 };
        }
        ENABLED != 0
    }
}

fn contains_i(s: *const u8, needle: &[u8]) -> bool {
    unsafe {
        if s.is_null() || IsBadReadPtr(s as *const c_void, 1) != FALSE {
            return false;
        }
        let mut i = 0usize;
        while *s.add(i) != 0 {
            let mut j = 0usize;
            while j < needle.len() {
                let a0 = *s.add(i + j);
                if a0 == 0 {
                    return false;
                }
                let a = if (b'A'..=b'Z').contains(&a0) { a0 + 32 } else { a0 };
                let b0 = needle[j];
                let b = if (b'A'..=b'Z').contains(&b0) { b0 + 32 } else { b0 };
                if a != b {
                    break;
                }
                j += 1;
            }
            if j == needle.len() {
                return true;
            }
            i += 1;
        }
        false
    }
}

fn log_scm_call(fn_name: &str, name: *const u8, result: usize, faked: bool) {
    unsafe {
        let mut line = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  SCM ");
        put_str(&mut line, &mut p, fn_name);
        if !name.is_null() && IsBadReadPtr(name as *const c_void, 1) == FALSE {
            put_str(&mut line, &mut p, " name=");
            let mut k = 0usize;
            loop {
                let c = *name.add(k);
                if c == 0 || p >= 170 {
                    break;
                }
                put_byte(&mut line, &mut p, c);
                k += 1;
            }
        }
        put_str(&mut line, &mut p, " -> ");
        put_hex(&mut line, &mut p, result as u32);
        if faked {
            put_str(&mut line, &mut p, " FAKED");
        }
        emit(&line, p);
    }
}

extern "system" fn hook_create_file_a(
    path: LPCSTR,
    access: DWORD,
    share: DWORD,
    sec: *mut c_void,
    disp: DWORD,
    attr: DWORD,
    templ: HANDLE,
) -> HANDLE {
    unsafe {
        let r = G_REAL_CREATE_FILE_A.unwrap()(path, access, share, sec, disp, attr, templ);
        if !path.is_null()
            && G_FILE_LOGGED < 100
            && (in_client_image(return_address())
                || contains_i(path, b".xem")
                || contains_i(path, b"xhunter")
                || contains_i(path, b"xigncode"))
        {
            G_FILE_LOGGED += 1;
            let mut line = [0u8; 320];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  CreateFileA ");
            let mut k = 0usize;
            loop {
                let c = *path.add(k);
                if c == 0 || p >= 220 {
                    break;
                }
                put_byte(&mut line, &mut p, c);
                k += 1;
            }
            put_str(&mut line, &mut p, " -> ");
            put_hex(&mut line, &mut p, r as u32);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, return_address());
            emit(&line, p);
        }
        r
    }
}

extern "system" fn hook_create_file_w(
    path: LPCWSTR,
    access: DWORD,
    share: DWORD,
    sec: *mut c_void,
    disp: DWORD,
    attr: DWORD,
    templ: HANDLE,
) -> HANDLE {
    unsafe {
        let r = G_REAL_CREATE_FILE_W.unwrap()(path, access, share, sec, disp, attr, templ);
        if !path.is_null() && IsBadReadPtr(path as *const c_void, 2) == FALSE {
            let mut narrow = [0u8; 260];
            let mut i = 0usize;
            while i < 259 && *path.add(i) != 0 {
                narrow[i] = *path.add(i) as u8;
                i += 1;
            }
            if contains_i(narrow.as_ptr(), b".xem")
                || contains_i(narrow.as_ptr(), b"xhunter")
                || contains_i(narrow.as_ptr(), b"xigncode")
            {
                let mut line = [0u8; 320];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  CreateFileW ");
                let mut k = 0usize;
                while narrow[k] != 0 && p < 220 {
                    put_byte(&mut line, &mut p, narrow[k]);
                    k += 1;
                }
                put_str(&mut line, &mut p, " -> ");
                put_hex(&mut line, &mut p, r as u32);
                put_str(&mut line, &mut p, " caller=");
                put_hex(&mut line, &mut p, return_address());
                emit(&line, p);
            }
        }
        r
    }
}

extern "system" fn hook_device_io_control(
    h: HANDLE,
    code: DWORD,
    inbuf: *mut c_void,
    inlen: DWORD,
    outbuf: *mut c_void,
    outlen: DWORD,
    done: *mut DWORD,
    ovl: *mut c_void,
) -> BOOL {
    unsafe {
        let r = G_REAL_DEVICE_IO.unwrap()(h, code, inbuf, inlen, outbuf, outlen, done, ovl);
        if G_FILE_LOGGED < 60 {
            G_FILE_LOGGED += 1;
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  DeviceIoControl h=");
            put_hex(&mut line, &mut p, h as u32);
            put_str(&mut line, &mut p, " code=");
            put_hex(&mut line, &mut p, code);
            put_str(&mut line, &mut p, " in=");
            put_hex(&mut line, &mut p, inlen);
            put_str(&mut line, &mut p, " out=");
            put_hex(&mut line, &mut p, outlen);
            put_str(&mut line, &mut p, " -> ");
            put_hex(&mut line, &mut p, r as u32);
            put_str(&mut line, &mut p, " err=");
            put_hex(&mut line, &mut p, GetLastError());
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, return_address());
            emit(&line, p);
        }
        r
    }
}

extern "system" fn hook_open_sc_manager_a(
    machine: LPCSTR,
    db: LPCSTR,
    access: DWORD,
) -> *mut c_void {
    unsafe {
        if fake_scm_enabled() {
            let r = fake_sc_handle();
            log_scm_call("OpenSCManagerA", core::ptr::null(), r as usize, true);
            return r;
        }
        let r = G_REAL_OPEN_SCM.unwrap()(machine, db, access);
        log_scm_call("OpenSCManagerA", core::ptr::null(), r as usize, false);
        r
    }
}

extern "system" fn hook_create_service_a(
    scm: *mut c_void,
    name: LPCSTR,
    display: LPCSTR,
    access: DWORD,
    typ: DWORD,
    start: DWORD,
    errctl: DWORD,
    binpath: LPCSTR,
    group: LPCSTR,
    tag: *mut DWORD,
    deps: LPCSTR,
    user: LPCSTR,
    pass: LPCSTR,
) -> *mut c_void {
    unsafe {
        if fake_scm_enabled() {
            let r = fake_sc_handle();
            log_scm_call("CreateServiceA(binpath)", binpath, r as usize, true);
            log_scm_call("CreateServiceA(name)", name, r as usize, true);
            return r;
        }
        let r = G_REAL_CREATE_SVC.unwrap()(
            scm, name, display, access, typ, start, errctl, binpath, group, tag, deps, user, pass,
        );
        log_scm_call("CreateServiceA", name, r as usize, false);
        r
    }
}

extern "system" fn hook_start_service_a(
    svc: *mut c_void,
    count: DWORD,
    args: *mut LPCSTR,
) -> BOOL {
    unsafe {
        if fake_scm_enabled() {
            log_scm_call("StartServiceA", core::ptr::null(), 1, true);
            return TRUE;
        }
        let r = G_REAL_START_SVC.unwrap()(svc, count, args);
        log_scm_call("StartServiceA", core::ptr::null(), r as usize, false);
        r
    }
}

extern "system" fn hook_open_service_a(
    scm: *mut c_void,
    name: LPCSTR,
    access: DWORD,
) -> *mut c_void {
    unsafe {
        if fake_scm_enabled() {
            let r = fake_sc_handle();
            log_scm_call("OpenServiceA", name, r as usize, true);
            return r;
        }
        let r = G_REAL_OPEN_SVC.unwrap()(scm, name, access);
        log_scm_call("OpenServiceA", name, r as usize, false);
        r
    }
}

// ------------------------------------------------------- xem entry tracing --
#[export_name = "g_xem_base"]
pub static mut G_XEM_BASE: u32 = 0;
#[export_name = "g_xem_entry"]
pub static mut G_XEM_ENTRY: u32 = 0;
#[export_name = "g_res_back"]
pub static mut G_RES_BACK: u32 = 0;
#[export_name = "g_res_last_mod"]
pub static mut G_RES_LAST_MOD: u32 = 0;
#[export_name = "g_res_last_hash"]
pub static mut G_RES_LAST_HASH: u32 = 0;
#[export_name = "g_res_retaddr"]
pub static mut G_RES_RETADDR: u32 = 0;
#[export_name = "g_entry_retaddr"]
pub static mut G_ENTRY_RETADDR: u32 = 0;

extern "system" fn stub_add_function_table(
    _a: *mut c_void,
    _b: u32,
    _c: u32,
) -> i32 {
    log_str("AYODANCE_SHIM  stub RtlAddFunctionTable called\n");
    1
}

extern "system" fn stub_delete_function_table(_a: *mut c_void) -> i32 {
    log_str("AYODANCE_SHIM  stub RtlDeleteFunctionTable called\n");
    1
}

#[no_mangle]
pub extern "cdecl" fn ResPostLogC(hash: u32, md: u32, result: u32) -> u32 {
    static mut LOGGED: u32 = 0;
    if hash == 0x4E62_601B {
        log_str("AYODANCE_SHIM  resolve override RtlAddFunctionTable\n");
        return stub_add_function_table as *const () as usize as u32;
    }
    if hash == 0x2715_4A05 {
        log_str("AYODANCE_SHIM  resolve override RtlDeleteFunctionTable\n");
        return stub_delete_function_table as *const () as usize as u32;
    }
    unsafe {
        if LOGGED >= 200 {
            return 0xFFFF_FFFF;
        }
        LOGGED += 1;
    }
    let mut line = [0u8; 192];
    let mut p = 0usize;
    put_str(&mut line, &mut p, "AYODANCE_SHIM  xem resolve mod=");
    put_hex(&mut line, &mut p, md);
    put_str(&mut line, &mut p, " hash=");
    put_hex(&mut line, &mut p, hash);
    put_str(&mut line, &mut p, " -> ");
    put_hex(&mut line, &mut p, result);
    emit(&line, p);
    0xFFFF_FFFF
}

#[no_mangle]
pub extern "cdecl" fn ResPreLogC(hash: u32, md: u32, _sarg: u32) {
    static mut LOGGED: u32 = 0;
    unsafe {
        G_RES_LAST_MOD = md;
        G_RES_LAST_HASH = hash;
        if LOGGED >= 200 {
            return;
        }
        LOGGED += 1;
    }
    let mut line = [0u8; 192];
    let mut p = 0usize;
    put_str(&mut line, &mut p, "AYODANCE_SHIM  xem resolve mod=");
    put_hex(&mut line, &mut p, md);
    put_str(&mut line, &mut p, " hash=");
    put_hex(&mut line, &mut p, hash);
    put_str(&mut line, &mut p, " sarg=");
    put_hex(&mut line, &mut p, _sarg);
    emit(&line, p);
}

#[no_mangle]
pub extern "cdecl" fn EntryPreLogC(arg1: u32, arg7: u32) {
    let mut line = [0u8; 192];
    let mut p = 0usize;
    put_str(&mut line, &mut p, "AYODANCE_SHIM  xem entry arg1(globals)=");
    put_hex(&mut line, &mut p, arg1);
    put_str(&mut line, &mut p, " arg7(module)=");
    put_hex(&mut line, &mut p, arg7);
    emit(&line, p);
    if arg1 != 0 {
        log_bytes("xem-globals-pre", arg1, 48);
    }
}

#[no_mangle]
pub extern "cdecl" fn EntryPostLogC(result: u32) {
    let mut line = [0u8; 128];
    let mut p = 0usize;
    put_str(&mut line, &mut p, "AYODANCE_SHIM  xem entry result=");
    put_hex(&mut line, &mut p, result);
    emit(&line, p);
}

core::arch::global_asm!(
    ".text",
    ".globl _ResThunk",
    "_ResThunk:",
    "    movl (%esp), %eax",
    "    movl %eax, _g_res_retaddr",
    "    pushl %edx",
    "    pushl %ecx",
    "    movl 12(%esp), %eax",
    "    pushl %eax",
    "    pushl %ecx",
    "    pushl %edx",
    "    call _ResPreLogC",
    "    addl $12, %esp",
    "    popl %ecx",
    "    popl %edx",
    "    pushl %ebp",
    "    movl %esp, %ebp",
    "    subl $0xBC, %esp",
    "    movl $_ResCont, 4(%ebp)",
    "    movl _g_res_back, %eax",
    "    jmp *%eax",
    ".globl _ResCont",
    "_ResCont:",
    "    pushl %eax",
    "    pushl %eax",
    "    movl _g_res_last_mod, %eax",
    "    pushl %eax",
    "    movl _g_res_last_hash, %eax",
    "    pushl %eax",
    "    call _ResPostLogC",
    "    addl $12, %esp",
    "    cmpl $-1, %eax",
    "    je 1f",
    "    popl %edx",
    "    movl _g_res_retaddr, %ecx",
    "    jmp *%ecx",
    "1:",
    "    popl %eax",
    "    movl _g_res_retaddr, %ecx",
    "    jmp *%ecx",
    ".globl _EntryThunk",
    "_EntryThunk:",
    "    movl (%esp), %eax",
    "    movl %eax, _g_entry_retaddr",
    "    movl 28(%esp), %eax",
    "    pushl %eax",
    "    movl 8(%esp), %eax",
    "    pushl %eax",
    "    call _EntryPreLogC",
    "    addl $8, %esp",
    "    pushl %ebp",
    "    movl %esp, %ebp",
    "    andl $-16, %esp",
    "    movl $_EntryCont, 4(%ebp)",
    "    movl _g_xem_entry, %eax",
    "    jmp *%eax",
    ".globl _EntryCont",
    "_EntryCont:",
    "    pushl %eax",
    "    pushl %eax",
    "    call _EntryPostLogC",
    "    addl $4, %esp",
    "    popl %eax",
    "    movl _g_entry_retaddr, %ecx",
    "    jmp *%ecx",
    options(att_syntax),
);

extern "C" {
    fn ResThunk();
    fn EntryThunk();
}

fn patch_xem_source(alloc_base: u32) {
    unsafe {
        if !env_flag(b"AYODANCE_XEM_PATCH\0") {
            return;
        }
        let mut exe = GetModuleHandleA(core::ptr::null());
        if exe.is_null() {
            exe = GetModuleHandleA(b"Audition.exe\0".as_ptr());
        }
        if exe.is_null() {
            return;
        }
        let src = exe as u32 + (0x00DE_06C0 - 0x0040_0000);
        G_XEM_BASE = alloc_base;
        G_XEM_ENTRY = alloc_base + 0x1CC6;
        G_RES_BACK = alloc_base + 0x16F9;

        let code = (src + 0x16F0) as *mut u8;
        if IsBadReadPtr(code as *const c_void, 9) == FALSE
            && code.read() == 0x55
            && code.add(1).read() == 0x8B
            && code.add(2).read() == 0xEC
            && code.add(3).read() == 0x81
            && code.add(4).read() == 0xEC
        {
            let mut old: DWORD = 0;
            VirtualProtect(code as *mut c_void, 16, PAGE_EXECUTE_READWRITE, &mut old);
            let rel = (ResThunk as *const () as usize).wrapping_sub((alloc_base + 0x16F0) as usize + 5) as u32;
            *code = 0xE9;
            *code.add(1) = rel as u8;
            *code.add(2) = (rel >> 8) as u8;
            *code.add(3) = (rel >> 16) as u8;
            *code.add(4) = (rel >> 24) as u8;
            for i in 5..9 {
                *code.add(i) = 0x90;
            }
            VirtualProtect(code as *mut c_void, 16, old, &mut old);
            FlushInstructionCache(GetCurrentProcess(), code as *const c_void, 16);
            log_str("AYODANCE_SHIM  xem resolver source patched\n");
        } else {
            log_str("AYODANCE_SHIM  xem resolver source bytes mismatch\n");
        }

        let code = (src + 0x1CC0) as *mut u8;
        if IsBadReadPtr(code as *const c_void, 6) == FALSE
            && code.read() == 0x55
            && code.add(1).read() == 0x8B
            && code.add(2).read() == 0xEC
            && code.add(3).read() == 0x83
            && code.add(4).read() == 0xE4
            && code.add(5).read() == 0xF0
        {
            let mut old: DWORD = 0;
            VirtualProtect(code as *mut c_void, 16, PAGE_EXECUTE_READWRITE, &mut old);
            let rel = (EntryThunk as *const () as usize).wrapping_sub((alloc_base + 0x1CC0) as usize + 5) as u32;
            *code = 0xE9;
            *code.add(1) = rel as u8;
            *code.add(2) = (rel >> 8) as u8;
            *code.add(3) = (rel >> 16) as u8;
            *code.add(4) = (rel >> 24) as u8;
            *code.add(5) = 0x90;
            VirtualProtect(code as *mut c_void, 16, old, &mut old);
            FlushInstructionCache(GetCurrentProcess(), code as *const c_void, 16);
            log_str("AYODANCE_SHIM  xem entry source patched\n");
        } else {
            log_str("AYODANCE_SHIM  xem entry source bytes mismatch\n");
        }

        let code = (src + 0x1200) as *mut u8;
        if IsBadReadPtr(code as *const c_void, 9) == FALSE
            && code.read() == 0x55
            && code.add(1).read() == 0x8B
            && code.add(2).read() == 0xEC
            && code.add(3).read() == 0x51
            && code.add(4).read() == 0x56
        {
            let mut old: DWORD = 0;
            VirtualProtect(code as *mut c_void, 16, PAGE_EXECUTE_READWRITE, &mut old);
            *code = 0x8B;
            *code.add(1) = 0xC1;
            *code.add(2) = 0xC2;
            *code.add(3) = 0x08;
            *code.add(4) = 0x00;
            for i in 5..9 {
                *code.add(i) = 0x90;
            }
            VirtualProtect(code as *mut c_void, 16, old, &mut old);
            FlushInstructionCache(GetCurrentProcess(), code as *const c_void, 16);
            log_str("AYODANCE_SHIM  xem searcher source patched (always found)\n");
        } else {
            log_str("AYODANCE_SHIM  xem searcher source bytes mismatch\n");
        }
    }
}

extern "system" fn dump_xem_thread(lp: LPVOID) -> DWORD {
    unsafe {
        let base = lp as *const u8;
        for _ in 0..4000 {
            if IsBadReadPtr(base.add(0x1000) as *const c_void, 16) == FALSE
                && (*(base.add(0x1000) as *const u32) != 0
                    || *(base.add(0x8000) as *const u32) != 0
                    || *(base.add(0x10000) as *const u32) != 0)
            {
                let f = CreateFileA(
                    b"Z:\\tmp\\opencode\\ayodance-shim\\xem.bin\0".as_ptr(),
                    GENERIC_WRITE,
                    0x1,
                    core::ptr::null(),
                    CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL,
                    core::ptr::null_mut(),
                );
                if !f.is_null() && f != INVALID_HANDLE_VALUE {
                    let mut written: DWORD = 0;
                    WriteFile(f, base as *const c_void, 0x20000, &mut written, core::ptr::null_mut());
                    CloseHandle(f);
                    G_XEM_DUMPED = true;
                    log_str("AYODANCE_SHIM  xem.bin dumped (delayed, post-copy)\n");
                }
                return 0;
            }
            Sleep(0);
        }
        log_str("AYODANCE_SHIM  xem dump timed out (copy never seen)\n");
        0
    }
}

extern "system" fn hook_virtual_alloc(
    addr: LPVOID,
    size: SIZE_T,
    typ: DWORD,
    prot: DWORD,
) -> LPVOID {
    unsafe {
        let r = G_REAL_VIRTUAL_ALLOC.unwrap()(addr, size, typ, prot);
        let caller = return_address();
        if !r.is_null() && in_client_image(caller) {
            if size >= 0x10000 && G_VALLOC_LOGGED < 50 {
                G_VALLOC_LOGGED += 1;
                let mut line = [0u8; 192];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  VirtualAlloc -> ");
                put_hex(&mut line, &mut p, r as u32);
                put_str(&mut line, &mut p, " size=");
                put_hex(&mut line, &mut p, size as u32);
                put_str(&mut line, &mut p, " prot=");
                put_hex(&mut line, &mut p, prot);
                put_str(&mut line, &mut p, " caller=");
                put_hex(&mut line, &mut p, caller);
                emit(&line, p);
            }
            if size == 0x20000 && (prot & 0x40) != 0 && (0x00CC_0000..0x00CD_0000).contains(&caller) {
                patch_xem_source(r as u32);
                if !G_XEM_DUMPED {
                    G_XEM_DUMPED = true;
                    CreateThread(
                        core::ptr::null(),
                        0,
                        Some(dump_xem_thread),
                        r,
                        0,
                        core::ptr::null_mut(),
                    );
                }
            }
        }
        r
    }
}

// ---------------------------------------------------------------- Nt hooks --
type NtStatus = u32;
type PfnNtCreateFile = Option<
    extern "system" fn(*mut c_void, u32, *mut c_void, *mut c_void, *mut i64, u32, u32, u32, u32, *mut c_void, u32) -> NtStatus,
>;
type PfnNtOpenFile =
    Option<extern "system" fn(*mut c_void, u32, *mut c_void, *mut c_void, u32, u32) -> NtStatus>;
type PfnNtDeviceIo =
    Option<extern "system" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void, *mut c_void, u32, *mut c_void, u32, *mut c_void, u32) -> NtStatus>;

static mut G_REAL_NT_CREATE: PfnNtCreateFile = None;
static mut G_REAL_NT_OPEN: PfnNtOpenFile = None;
static mut G_REAL_NT_IO: PfnNtDeviceIo = None;
static mut G_NT_LOGGED: u32 = 0;

fn log_nt_object_name(what: &str, oa: *const c_void, status: NtStatus) {
    unsafe {
        if G_NT_LOGGED >= 80 {
            return;
        }
        G_NT_LOGGED += 1;
        let mut line = [0u8; 320];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, what);
        put_str(&mut line, &mut p, " status=");
        put_hex(&mut line, &mut p, status);
        let mut nameptr: *const c_void = core::ptr::null();
        if !oa.is_null() && IsBadReadPtr((oa as *const u8).add(8) as *const c_void, 4) == FALSE {
            nameptr = *((oa as *const u8).add(8) as *const *const c_void);
        }
        if !nameptr.is_null() && IsBadReadPtr(nameptr, 4) == FALSE {
            let len = *(nameptr as *const u16);
            let buf = *((nameptr as *const u8).add(4) as *const *const u16);
            if !buf.is_null() && IsBadReadPtr(buf as *const c_void, 2) == FALSE {
                put_str(&mut line, &mut p, " name=");
                let mut i = 0usize;
                while (i as u32) < (len as u32) / 2 && p < 250 {
                    let ch = *buf.add(i);
                    put_byte(&mut line, &mut p, if (0x20..0x7F).contains(&ch) { ch as u8 } else { b'.' });
                    i += 1;
                }
            }
        }
        put_str(&mut line, &mut p, " caller=");
        put_hex(&mut line, &mut p, return_address());
        emit(&line, p);
    }
}

extern "system" fn hook_nt_create_file(
    handle: *mut c_void,
    access: u32,
    oa: *mut c_void,
    iosb: *mut c_void,
    allocsize: *mut i64,
    attrs: u32,
    share: u32,
    disp: u32,
    options: u32,
    ea: *mut c_void,
    ealen: u32,
) -> NtStatus {
    unsafe {
        let r = G_REAL_NT_CREATE.unwrap()(
            handle, access, oa, iosb, allocsize, attrs, share, disp, options, ea, ealen,
        );
        log_nt_object_name("NtCreateFile", oa, r);
        r
    }
}

extern "system" fn hook_nt_open_file(
    handle: *mut c_void,
    access: u32,
    oa: *mut c_void,
    iosb: *mut c_void,
    share: u32,
    options: u32,
) -> NtStatus {
    unsafe {
        let r = G_REAL_NT_OPEN.unwrap()(handle, access, oa, iosb, share, options);
        log_nt_object_name("NtOpenFile", oa, r);
        r
    }
}

extern "system" fn hook_nt_device_io(
    h: *mut c_void,
    event: *mut c_void,
    apc: *mut c_void,
    ctx: *mut c_void,
    iosb: *mut c_void,
    code: u32,
    inbuf: *mut c_void,
    inlen: u32,
    outbuf: *mut c_void,
    outlen: u32,
) -> NtStatus {
    unsafe {
        let r = G_REAL_NT_IO.unwrap()(h, event, apc, ctx, iosb, code, inbuf, inlen, outbuf, outlen);
        if G_NT_LOGGED < 80 {
            G_NT_LOGGED += 1;
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  NtDeviceIoControlFile h=");
            put_hex(&mut line, &mut p, h as u32);
            put_str(&mut line, &mut p, " code=");
            put_hex(&mut line, &mut p, code);
            put_str(&mut line, &mut p, " in=");
            put_hex(&mut line, &mut p, inlen);
            put_str(&mut line, &mut p, " out=");
            put_hex(&mut line, &mut p, outlen);
            put_str(&mut line, &mut p, " -> ");
            put_hex(&mut line, &mut p, r);
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, return_address());
            emit(&line, p);
        }
        r
    }
}

fn install_nt_file_hooks() {
    unsafe {
        let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if ntdll.is_null() {
            return;
        }
        let t = make_trampoline_var(GetProcAddress(ntdll, b"NtCreateFile\0".as_ptr()));
        if !t.is_null() {
            G_REAL_NT_CREATE = Some(core::mem::transmute(t));
            patch_export(ntdll, b"NtCreateFile\0", hook_nt_create_file as *const () as usize as *const c_void);
        }
        let t = make_trampoline_var(GetProcAddress(ntdll, b"NtOpenFile\0".as_ptr()));
        if !t.is_null() {
            G_REAL_NT_OPEN = Some(core::mem::transmute(t));
            patch_export(ntdll, b"NtOpenFile\0", hook_nt_open_file as *const () as usize as *const c_void);
        }
        let t = make_trampoline_var(GetProcAddress(ntdll, b"NtDeviceIoControlFile\0".as_ptr()));
        if !t.is_null() {
            G_REAL_NT_IO = Some(core::mem::transmute(t));
            patch_export(
                ntdll,
                b"NtDeviceIoControlFile\0",
                hook_nt_device_io as *const () as usize as *const c_void,
            );
        }
        if G_REAL_NT_CREATE.is_some() && G_REAL_NT_OPEN.is_some() && G_REAL_NT_IO.is_some() {
            log_str("AYODANCE_SHIM  nt file hooks installed\n");
        } else {
            log_str("AYODANCE_SHIM  nt file hooks trampoline failed\n");
        }
    }
}

pub fn install_xign_file_hooks() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        let k = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        if !k.is_null() {
            let t = make_trampoline_var(GetProcAddress(k, b"CreateFileA\0".as_ptr()));
            if !t.is_null() {
                G_REAL_CREATE_FILE_A = Some(core::mem::transmute(t));
                patch_export(k, b"CreateFileA\0", hook_create_file_a as *const () as usize as *const c_void);
            }
            let t = make_trampoline_var(GetProcAddress(k, b"CreateFileW\0".as_ptr()));
            if !t.is_null() {
                G_REAL_CREATE_FILE_W = Some(core::mem::transmute(t));
                patch_export(k, b"CreateFileW\0", hook_create_file_w as *const () as usize as *const c_void);
            }
            let t = make_trampoline_var(GetProcAddress(k, b"VirtualAlloc\0".as_ptr()));
            if !t.is_null() {
                G_REAL_VIRTUAL_ALLOC = Some(core::mem::transmute(t));
                patch_export(k, b"VirtualAlloc\0", hook_virtual_alloc as *const () as usize as *const c_void);
            }
            let t = make_trampoline_var(GetProcAddress(k, b"DeviceIoControl\0".as_ptr()));
            if !t.is_null() {
                G_REAL_DEVICE_IO = Some(core::mem::transmute(t));
                patch_export(k, b"DeviceIoControl\0", hook_device_io_control as *const () as usize as *const c_void);
            }
        }
        let mut adv = GetModuleHandleA(b"advapi32.dll\0".as_ptr());
        if adv.is_null() {
            adv = LoadLibraryA(b"advapi32.dll\0".as_ptr());
        }
        if !adv.is_null() {
            let t = make_trampoline_var(GetProcAddress(adv, b"OpenSCManagerA\0".as_ptr()));
            if !t.is_null() {
                G_REAL_OPEN_SCM = Some(core::mem::transmute(t));
                patch_export(adv, b"OpenSCManagerA\0", hook_open_sc_manager_a as *const () as usize as *const c_void);
            }
            let t = make_trampoline_var(GetProcAddress(adv, b"CreateServiceA\0".as_ptr()));
            if !t.is_null() {
                G_REAL_CREATE_SVC = Some(core::mem::transmute(t));
                patch_export(adv, b"CreateServiceA\0", hook_create_service_a as *const () as usize as *const c_void);
            }
            let t = make_trampoline_var(GetProcAddress(adv, b"StartServiceA\0".as_ptr()));
            if !t.is_null() {
                G_REAL_START_SVC = Some(core::mem::transmute(t));
                patch_export(adv, b"StartServiceA\0", hook_start_service_a as *const () as usize as *const c_void);
            }
            let t = make_trampoline_var(GetProcAddress(adv, b"OpenServiceA\0".as_ptr()));
            if !t.is_null() {
                G_REAL_OPEN_SVC = Some(core::mem::transmute(t));
                patch_export(adv, b"OpenServiceA\0", hook_open_service_a as *const () as usize as *const c_void);
            }
        }
        install_nt_file_hooks();
        let mut line = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  filehooks CFa=");
        put_hex(&mut line, &mut p, G_REAL_CREATE_FILE_A.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " CFw=");
        put_hex(&mut line, &mut p, G_REAL_CREATE_FILE_W.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " DIO=");
        put_hex(&mut line, &mut p, G_REAL_DEVICE_IO.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " OSCM=");
        put_hex(&mut line, &mut p, G_REAL_OPEN_SCM.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " CSV=");
        put_hex(&mut line, &mut p, G_REAL_CREATE_SVC.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " SSV=");
        put_hex(&mut line, &mut p, G_REAL_START_SVC.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " OSV=");
        put_hex(&mut line, &mut p, G_REAL_OPEN_SVC.map(|f| f as usize as u32).unwrap_or(0));
        emit(&line, p);
    }
}

// ------------------------------------------------------------- fake XIGNCODE --
static mut G_FAKE_XIGN_CALLS: u32 = 0;
static mut G_HB_CALLS: u32 = 0;

/// Fault-free readability check (VirtualQuery instead of
/// IsBadReadPtr): probing a bad pointer such as the small-int
/// service id arrives as `b` on heartbeat calls faults in
/// kernel32, where our VEH would intercept the probe and corrupt
/// registers. VirtualQuery never faults. Also rejects anything
/// below 0x10000 outright (service ids, lengths, flags).
fn ptr_ok(p: *const c_void, len: usize, write: bool) -> bool {
    unsafe {
        let addr = p as u32;
        if addr < 0x10000 {
            return false;
        }
        let mut mbi = MEMORY_BASIC_INFORMATION {
            base_address: core::ptr::null_mut(),
            allocation_base: core::ptr::null_mut(),
            allocation_protect: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            typ: 0,
        };
        if VirtualQuery(p, &mut mbi, core::mem::size_of::<MEMORY_BASIC_INFORMATION>()) == 0 {
            return false;
        }
        if mbi.state != MEM_COMMIT {
            return false;
        }
        if mbi.protect & (PAGE_NOACCESS | PAGE_GUARD) != 0 {
            return false;
        }
        if write {
            let base_prot = mbi.protect & 0xFF;
            if ![0x04u32, 0x08, 0x40, 0x80].contains(&base_prot) {
                return false;
            }
        }
        let rbase = mbi.base_address as u32;
        let rend = rbase.wrapping_add(mbi.region_size as u32);
        let pend = addr.wrapping_add(len as u32);
        pend > addr && pend <= rend
    }
}

extern "system" fn stub_ret0() -> i32 {
    1
}

extern "system" fn fake_xign_stub(a: i32, b: *mut c_void) -> i32 {
    unsafe {
        if G_FAKE_XIGN_CALLS < 200 {
            G_FAKE_XIGN_CALLS += 1;
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  FakeXignStub call=");
            put_hex(&mut line, &mut p, G_FAKE_XIGN_CALLS);
            put_str(&mut line, &mut p, " ret=");
            put_hex(&mut line, &mut p, return_address());
            put_str(&mut line, &mut p, " a0=");
            put_hex(&mut line, &mut p, a as u32);
            put_str(&mut line, &mut p, " a1=");
            put_hex(&mut line, &mut p, b as u32);
            emit(&line, p);
        }
        let av = a as u32;
        // Heartbeat-style call: first arg is the address of a slot in
        // the fake-globals struct (login calls never look like this).
        // Capture request state, flush immediately, and snapshot the
        // NETLOG ring so the triggering packet survives whatever the
        // caller does next. Keep the slot pointing at this logging
        // stub for the first 20 such calls so the cadence stays
        // visible; only then swap in the silent stub_ret0.
        let is_hb = (0x03C4_EC00..0x03C4_ED00).contains(&av);
        let mut hb_no = 0u32;
        if is_hb {
            G_HB_CALLS += 1;
            hb_no = G_HB_CALLS;
            if hb_no <= 20 {
                let ret = return_address();
                let mut line = [0u8; 224];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  hb call=");
                put_hex(&mut line, &mut p, hb_no);
                put_str(&mut line, &mut p, " ret=");
                put_hex(&mut line, &mut p, ret);
                put_str(&mut line, &mut p, " a0=");
                put_hex(&mut line, &mut p, av);
                put_str(&mut line, &mut p, " a1=");
                put_hex(&mut line, &mut p, b as u32);
                put_str(&mut line, &mut p, " slot=");
                if ptr_ok(av as *const c_void, 4, false) {
                    put_hex(&mut line, &mut p, *(av as *const u32));
                } else {
                    put_str(&mut line, &mut p, "unreadable");
                }
                emit(&line, p);
                log_bytes("hb-globals", av.wrapping_sub(0x40), 0xC0);
                log_bytes("hb-caller", ret.wrapping_sub(0x60), 0xC0);
                let framep = (&a as *const i32 as u32).wrapping_sub(0x20);
                log_bytes("hb-stack", framep, 0x80);
                crate::hooks::install_exit_iat_hooks();
            crate::hooks::install_dinput_hooks();
                flush_log();
                crate::net::dump_net_ring("hb-stub");
                flush_log();
            }
            if hb_no > 20 && ptr_ok(av as *const c_void, 4, true) {
                *(av as *mut usize) = stub_ret0 as *const () as usize;
            }
        }
        static mut FAKE_SESSION: [usize; 0x80] = [0; 0x80];
        static mut SESSION_READY: bool = false;
        if !SESSION_READY {
            SESSION_READY = true;
            for slot in FAKE_SESSION.iter_mut() {
                *slot = fake_xign_stub as *const () as usize;
            }
        }
        if !b.is_null() && ptr_ok(b, 4, false) {
            let inner = *(b as *const usize);
            let iv = inner as u32;
            if inner != 0
                && (0x03C4_EC00..0x03C4_ED00).contains(&iv)
                && ptr_ok(inner as *const c_void, 4, true)
            {
                *(inner as *mut usize) = stub_ret0 as *const () as usize;
            } else if ptr_ok(b, 4, true) {
                *(b as *mut usize) = FAKE_SESSION.as_ptr() as usize;
            }
        }
        if G_FAKE_XIGN_CALLS >= 12 {
            core::arch::asm!("pushfd", "or dword ptr [esp], 0x100", "popfd");
        }
        1
    }
}

pub fn write_fake_globals() {
    unsafe {
        let stub = fake_xign_stub as *const () as usize as u32;
        let stub0 = stub_ret0 as *const () as usize as u32;
        *(0x03C4_EC64 as *mut u32) = stub;
        *(0x03C4_EC54 as *mut u32) = stub;
        *(0x03C4_EC4C as *mut u32) = stub;
        *(0x03C4_EC70 as *mut u32) = stub;
        *(0x03C4_EC5C as *mut u32) = stub0;
        *(0x03C4_EC6C as *mut u32) = stub;
        *(0x03C4_EC58 as *mut u32) = stub0;
        *(0x03C4_EC60 as *mut u32) = stub;
        *(0x03C4_EC68 as *mut u32) = stub;
        *(0x03D0_2510 as *mut u32) = 1;
    }
}

#[export_name = "g_cc2f90_back"]
pub static mut G_CC2F90_BACK: u32 = 0;
#[export_name = "g_cc2f10_back"]
pub static mut G_CC2F10_BACK: u32 = 0;
#[export_name = "g_cc2f10_addr"]
pub static mut G_CC2F10_ADDR: u32 = 0;
#[export_name = "g_cc2f10_ret"]
pub static mut G_CC2F10_RET: u32 = 0;

core::arch::global_asm!(
    ".text",
    ".globl _Cc2f90Thunk",
    "_Cc2f90Thunk:",
    "    call _Cc2f90GlobalsC",
    "    pushl %ebp",
    "    movl %esp, %ebp",
    "    subl $0x418, %esp",
    "    movl _g_cc2f90_back, %eax",
    "    jmp *%eax",
    ".globl _Cc2f10Thunk",
    "_Cc2f10Thunk:",
    "    call _Cc2f90GlobalsC",
    "    pushl %ebp",
    "    movl %esp, %ebp",
    "    movl 0x03C4EC64, %eax",
    "    movl _g_cc2f10_back, %ecx",
    "    jmp *%ecx",
    ".globl _Cc2f10CallThunk",
    "_Cc2f10CallThunk:",
    "    call _Cc2f90GlobalsC",
    "    movl _g_cc2f10_ret, %eax",
    "    pushl %eax",
    "    movl _g_cc2f10_addr, %eax",
    "    jmp *%eax",
    options(att_syntax),
);

extern "C" {
    fn Cc2f90Thunk();
    fn Cc2f10Thunk();
    fn Cc2f10CallThunk();
}

#[no_mangle]
pub extern "cdecl" fn Cc2f90GlobalsC() {
    static mut CALLS: u32 = 0;
    write_fake_globals();
    unsafe {
        if CALLS < 4 {
            log_str("AYODANCE_SHIM  CC2F90 hook: fake globals written\n");
        }
        CALLS += 1;
    }
}

fn patch_site(site: u32, code: *mut u8, thunk: usize, nops: usize) {
    unsafe {
        let mut old: DWORD = 0;
        VirtualProtect(code as *mut c_void, 16, PAGE_EXECUTE_READWRITE, &mut old);
        let rel = thunk.wrapping_sub(site as usize + 5) as u32;
        *code = 0xE9;
        *code.add(1) = rel as u8;
        *code.add(2) = (rel >> 8) as u8;
        *code.add(3) = (rel >> 16) as u8;
        *code.add(4) = (rel >> 24) as u8;
        for i in 0..nops {
            *code.add(5 + i) = 0x90;
        }
        VirtualProtect(code as *mut c_void, 16, old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), code as *const c_void, 16);
    }
}

fn patch_cc2f10_entry(exe: HMODULE) {
    static mut DONE: bool = false;
    unsafe {
        if DONE || exe.is_null() {
            return;
        }
        let site = exe as u32 + (0x00CC_2F10 - 0x0040_0000);
        let code = site as *mut u8;
        if IsBadReadPtr(code as *const c_void, 8) != FALSE
            || !(code.read() == 0x55
                && code.add(1).read() == 0x8B
                && code.add(2).read() == 0xEC
                && code.add(3).read() == 0xA1)
        {
            return;
        }
        DONE = true;
        G_CC2F10_BACK = site + 8;
        patch_site(site, code, Cc2f10Thunk as *const () as usize, 3);
        log_str("AYODANCE_SHIM  CC2F10 hook installed\n");
    }
}

fn patch_cc2f10_callsite(exe: HMODULE) {
    static mut DONE: bool = false;
    unsafe {
        if DONE || exe.is_null() {
            return;
        }
        let site = exe as u32 + (0x00CC_2D5C - 0x0040_0000);
        let code = site as *mut u8;
        if IsBadReadPtr(code as *const c_void, 5) != FALSE {
            return;
        }
        if code.read() == 0xE9 {
            DONE = true;
            return;
        }
        if code.read() != 0xE8 {
            return;
        }
        DONE = true;
        G_CC2F10_ADDR = exe as u32 + (0x00CC_2F10 - 0x0040_0000);
        G_CC2F10_RET = site + 5;
        patch_site(site, code, Cc2f10CallThunk as *const () as usize, 0);
        log_str("AYODANCE_SHIM  CC2D5C callsite hook installed\n");
    }
}

fn verify_xign_patches(exe: HMODULE) {
    static mut REV10: u32 = 0;
    static mut REVCALL: u32 = 0;
    unsafe {
        if exe.is_null() {
            return;
        }
        let site10 = exe as u32 + (0x00CC_2F10 - 0x0040_0000);
        let sitecall = exe as u32 + (0x00CC_2D5C - 0x0040_0000);
        let c10 = site10 as *mut u8;
        let ccall = sitecall as *mut u8;
        if IsBadReadPtr(c10 as *const c_void, 4) == FALSE
            && c10.read() == 0x55
            && c10.add(1).read() == 0x8B
            && c10.add(2).read() == 0xEC
        {
            G_CC2F10_BACK = site10 + 8;
            patch_site(site10, c10, Cc2f10Thunk as *const () as usize, 3);
            REV10 += 1;
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  CC2F10 entry re-patched rev=");
            put_hex(&mut line, &mut p, REV10);
            emit(&line, p);
        }
        if IsBadReadPtr(ccall as *const c_void, 5) == FALSE && ccall.read() == 0xE8 {
            G_CC2F10_ADDR = site10;
            G_CC2F10_RET = sitecall + 5;
            patch_site(sitecall, ccall, Cc2f10CallThunk as *const () as usize, 0);
            REVCALL += 1;
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  CC2D5C callsite re-patched rev=");
            put_hex(&mut line, &mut p, REVCALL);
            emit(&line, p);
        }
    }
}

extern "system" fn fake_xign_poll(_lp: LPVOID) -> DWORD {
    unsafe {
        let mut exe = GetModuleHandleA(core::ptr::null());
        if exe.is_null() {
            exe = GetModuleHandleA(b"Audition.exe\0".as_ptr());
        }
        if exe.is_null() {
            return 0;
        }
        let site = exe as u32 + (0x00CC_2F90 - 0x0040_0000);
        let code = site as *mut u8;
        for i in 0..800 {
            patch_cc2f10_entry(exe);
            patch_cc2f10_callsite(exe);
            install_5940_stub();
            crate::hooks::install_exit_iat_hooks();
            crate::hooks::install_dinput_hooks();
            if i > 5 {
                verify_xign_patches(exe);
            }
            if IsBadReadPtr(code as *const c_void, 9) == FALSE
                && code.read() == 0x55
                && code.add(1).read() == 0x8B
                && code.add(2).read() == 0xEC
                && code.add(3).read() == 0x81
                && code.add(4).read() == 0xEC
            {
                G_CC2F90_BACK = site + 9;
                patch_site(site, code, Cc2f90Thunk as *const () as usize, 4);
                log_str("AYODANCE_SHIM  CC2F90 hook installed\n");
                return 0;
            }
            Sleep(10);
        }
        log_str("AYODANCE_SHIM  CC2F90 hook: prologue never appeared\n");
        0
    }
}

pub fn install_fake_xign() {
    static mut POLL_STARTED: bool = false;
    unsafe {
        if !env_default_on(b"AYODANCE_FAKE_XIGN\0", b"AYODANCE_NO_FAKE_XIGN\0") {
            return;
        }
        let mut exe = GetModuleHandleA(core::ptr::null());
        if exe.is_null() {
            exe = GetModuleHandleA(b"Audition.exe\0".as_ptr());
        }
        if !POLL_STARTED {
            POLL_STARTED = true;
            CreateThread(
                core::ptr::null(),
                0,
                Some(fake_xign_poll),
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            );
        }
        let stub = fake_xign_stub as *const () as usize as u32;
        *(0x03C4_EC64 as *mut u32) = stub;
        *(0x03C4_EC54 as *mut u32) = stub;
        *(0x03C4_EC4C as *mut u32) = stub;
        *(0x03C4_EC70 as *mut u32) = stub;
        *(0x03D0_2510 as *mut u32) = 1;
        log_str("AYODANCE_SHIM  fake xigncode globals installed\n");
        for &site0 in &[0x00CC_2D66u32, 0x00CC_3796] {
            let va = if !exe.is_null() {
                site0 - 0x0040_0000 + exe as u32
            } else {
                site0
            };
            let code = va as *mut u8;
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  xign jump site ");
            put_hex(&mut line, &mut p, va);
            put_str(&mut line, &mut p, " byte=");
            if IsBadReadPtr(code as *const c_void, 2) == FALSE {
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(code.read() >> 4) as usize]);
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(code.read() & 0xF) as usize]);
                put_byte(&mut line, &mut p, b' ');
                let b1 = code.add(1).read();
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(b1 >> 4) as usize]);
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(b1 & 0xF) as usize]);
            } else {
                put_str(&mut line, &mut p, "unreadable");
            }
            emit(&line, p);
            if IsBadReadPtr(code as *const c_void, 2) == FALSE && code.read() == 0x75 {
                let mut old: DWORD = 0;
                VirtualProtect(code as *mut c_void, 4, PAGE_EXECUTE_READWRITE, &mut old);
                *code = 0xEB;
                VirtualProtect(code as *mut c_void, 4, old, &mut old);
                FlushInstructionCache(GetCurrentProcess(), code as *const c_void, 4);
                log_str("AYODANCE_SHIM  xign jump forced taken\n");
            }
        }
    }
}
