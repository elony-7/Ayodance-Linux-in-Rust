// SPDX-License-Identifier: LGPL-2.1-or-later
//! Minimal Win32 FFI surface (kernel32 only), mirroring the C++ proxy's
//! import set. Types are the i686 Windows ABI types.

#![allow(non_camel_case_types, dead_code)]

use core::ffi::c_void;

pub type DWORD = u32;
pub type BOOL = i32;
pub type LONG = i32;
pub type UINT = u32;
pub type HANDLE = *mut c_void;
pub type HMODULE = *mut c_void;
pub type HINSTANCE = *mut c_void;
pub type HWND = *mut c_void;
pub type LPVOID = *mut c_void;
pub type LPSTR = *mut u8;
pub type LPCSTR = *const u8;
pub type LPWSTR = *mut u16;
pub type LPCWSTR = *const u16;
pub type SIZE_T = usize;
pub type ULONG_PTR = usize;
pub type FARPROC = *const c_void;

pub const TRUE: BOOL = 1;
pub const FALSE: BOOL = 0;
pub const DLL_PROCESS_ATTACH: DWORD = 1;
pub const PAGE_NOACCESS: DWORD = 0x01;
pub const PAGE_READONLY: DWORD = 0x02;
pub const PAGE_READWRITE: DWORD = 0x04;
pub const PAGE_EXECUTE_READ: DWORD = 0x20;
pub const PAGE_EXECUTE_READWRITE: DWORD = 0x40;
pub const PAGE_GUARD: DWORD = 0x100;
pub const MEM_COMMIT: DWORD = 0x1000;
pub const MEM_RESERVE: DWORD = 0x2000;
pub const MEM_RELEASE: DWORD = 0x8000;
pub const GENERIC_WRITE: DWORD = 0x4000_0000;
pub const CREATE_ALWAYS: DWORD = 2;
pub const OPEN_ALWAYS: DWORD = 4;
pub const FILE_ATTRIBUTE_NORMAL: DWORD = 0x80;
pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
pub const WAIT_OBJECT_0: DWORD = 0;
pub const INFINITE: DWORD = 0xFFFF_FFFF;
pub const EXCEPTION_ACCESS_VIOLATION: DWORD = 0xC000_0005;
pub const EXCEPTION_CONTINUE_EXECUTION: LONG = -1;
pub const EXCEPTION_CONTINUE_SEARCH: LONG = 0;
pub const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: DWORD = 0x4;
pub const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: DWORD = 0x2;

#[repr(C)]
pub struct CONTEXT {
    pub context_flags: DWORD,
    pub dr0: DWORD,
    pub dr1: DWORD,
    pub dr2: DWORD,
    pub dr3: DWORD,
    pub dr6: DWORD,
    pub dr7: DWORD,
    pub float_save: [u8; 112],
    // winnt.h order: SegGs, SegFs, SegEs, SegDs; SegSs comes after Esp.
    pub seg_gs: DWORD,
    pub seg_fs: DWORD,
    pub seg_es: DWORD,
    pub seg_ds: DWORD,
    pub edi: DWORD,
    pub esi: DWORD,
    pub ebx: DWORD,
    pub edx: DWORD,
    pub ecx: DWORD,
    pub eax: DWORD,
    pub ebp: DWORD,
    pub eip: DWORD,
    pub seg_cs: DWORD,
    pub eflags: DWORD,
    pub esp: DWORD,
    pub seg_ss: DWORD,
    pub extended_registers: [u8; 512],
}

#[repr(C)]
pub struct EXCEPTION_RECORD {
    pub exception_code: DWORD,
    pub exception_flags: DWORD,
    pub exception_record: *mut EXCEPTION_RECORD,
    pub exception_address: LPVOID,
    pub number_parameters: DWORD,
    pub exception_information: [ULONG_PTR; 15],
}

#[repr(C)]
pub struct EXCEPTION_POINTERS {
    pub exception_record: *mut EXCEPTION_RECORD,
    pub context_record: *mut CONTEXT,
}

pub type PVECTORED_EXCEPTION_HANDLER = Option<
    extern "system" fn(*mut EXCEPTION_POINTERS) -> LONG,
>;
pub type LPTHREAD_START_ROUTINE =
    Option<extern "system" fn(LPVOID) -> DWORD>;

extern "system" {
    pub fn DisableThreadLibraryCalls(h: HMODULE) -> BOOL;
    pub fn OutputDebugStringA(s: LPCSTR);
    pub fn AddVectoredExceptionHandler(
        first: ULONG_PTR,
        handler: PVECTORED_EXCEPTION_HANDLER,
    ) -> LPVOID;
    pub fn GetModuleHandleA(name: LPCSTR) -> HMODULE;
    pub fn GetModuleHandleExA(flags: DWORD, addr: LPCSTR, mod_: *mut HMODULE) -> BOOL;
    pub fn GetModuleFileNameA(mod_: HMODULE, buf: LPSTR, size: DWORD) -> DWORD;
    pub fn GetProcAddress(mod_: HMODULE, name: LPCSTR) -> FARPROC;
    pub fn LoadLibraryA(name: LPCSTR) -> HMODULE;
    pub fn LoadLibraryW(name: LPCWSTR) -> HMODULE;
    pub fn FreeLibrary(h: HMODULE) -> BOOL;
    pub fn lstrcpyA(dst: LPSTR, src: LPCSTR) -> LPSTR;
    pub fn lstrlenA(s: LPCSTR) -> i32;
    pub fn IsBadReadPtr(ptr: *const c_void, len: usize) -> BOOL;
    pub fn IsBadWritePtr(ptr: *mut c_void, len: usize) -> BOOL;
    pub fn VirtualProtect(addr: LPVOID, size: SIZE_T, new_prot: DWORD, old: *mut DWORD) -> BOOL;
    pub fn VirtualAlloc(addr: LPVOID, size: SIZE_T, typ: DWORD, prot: DWORD) -> LPVOID;
    pub fn VirtualFree(addr: LPVOID, size: SIZE_T, typ: DWORD) -> BOOL;
    pub fn FlushInstructionCache(proc: HANDLE, base: *const c_void, size: SIZE_T) -> BOOL;
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn CreateFileA(
        name: LPCSTR,
        access: DWORD,
        share: DWORD,
        sec: *const c_void,
        creation: DWORD,
        flags: DWORD,
        templ: HANDLE,
    ) -> HANDLE;
    pub fn WriteFile(
        h: HANDLE,
        buf: *const c_void,
        len: DWORD,
        written: *mut DWORD,
        overlapped: *mut c_void,
    ) -> BOOL;
    pub fn ReadFile(
        h: HANDLE,
        buf: *mut c_void,
        len: DWORD,
        read: *mut DWORD,
        overlapped: *mut c_void,
    ) -> BOOL;
    pub fn CloseHandle(h: HANDLE) -> BOOL;
    pub fn FlushFileBuffers(h: HANDLE) -> BOOL;
    pub fn GetEnvironmentVariableA(name: LPCSTR, buf: LPSTR, size: DWORD) -> DWORD;
    pub fn SetLastError(code: DWORD);
    pub fn GetLastError() -> DWORD;
    pub fn GetTickCount() -> DWORD;
    pub fn Sleep(ms: DWORD);
    pub fn CreateThread(
        attr: *const c_void,
        stack: SIZE_T,
        start: LPTHREAD_START_ROUTINE,
        param: LPVOID,
        flags: DWORD,
        tid: *mut DWORD,
    ) -> HANDLE;
    // NOTE: InterlockedExchange/Increment are intentionally NOT declared
    // here. On i686-windows-gnu rustc lowers direct calls to them into a
    // direct call *to the IAT slot address* (executing pointer bytes as
    // code -> PRIV_INSTRUCTION crash inside our own VEH handler). Use the
    // inline-asm implementations below instead.
    pub fn ExitThread(code: DWORD);
    pub fn GetForegroundWindow() -> HWND;
    pub fn PostMessageA(hwnd: HWND, msg: UINT, wparam: usize, lparam: isize) -> BOOL;
    pub fn SetForegroundWindow(hwnd: HWND) -> BOOL;
    pub fn GetCurrentProcessId() -> DWORD;
    pub fn GetCurrentThreadId() -> DWORD;
}

#[repr(C)]
pub struct MEMORY_BASIC_INFORMATION {
    pub base_address: LPVOID,
    pub allocation_base: LPVOID,
    pub allocation_protect: DWORD,
    pub region_size: usize,
    pub state: DWORD,
    pub protect: DWORD,
    pub typ: DWORD,
}

extern "system" {
    pub fn VirtualQuery(
        addr: *const c_void,
        mbi: *mut MEMORY_BASIC_INFORMATION,
        len: usize,
    ) -> usize;
}

/// Atomic exchange via `lock xchg` (see note above re: kernel32 decl).
#[inline(always)]
pub fn interlocked_exchange(target: *mut LONG, value: LONG) -> LONG {
    let mut v = value;
    unsafe {
        core::arch::asm!(
            "xchg {v:e}, [{t:e}]",
            t = in(reg) target,
            v = inout(reg) v,
            options(nostack),
        );
    }
    v
}

/// Atomic increment via `lock xadd`, returns the new value.
#[inline(always)]
pub fn interlocked_increment(target: *mut LONG) -> LONG {
    let mut one: LONG = 1;
    unsafe {
        core::arch::asm!(
            "lock xadd [{t:e}], {v:e}",
            t = in(reg) target,
            v = inout(reg) one,
            options(nostack),
        );
    }
    one + 1
}

pub fn cstr(s: &str) -> *const u8 {
    // Callers pass string literals; ensure NUL-terminated usage stays valid
    // by only ever pointing at literals that include the terminator via
    // concat in macros below. This helper is for completeness.
    s.as_ptr()
}
