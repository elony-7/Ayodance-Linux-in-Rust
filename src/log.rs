// SPDX-License-Identifier: LGPL-2.1-or-later
//! Tracer output + small string-building helpers.
//!
//! Port of the C++ LogRaw/Put/PutHex/LogBytes/LogHex/LogDword/LogMem/
//! LogPtrModule/LogFrames helpers. OutputDebugStringA raises
//! DBG_PRINTEXCEPTION_C on every call and re-enters our own VEH, so --
//! exactly like the C++ version -- bytes go straight to a file via
//! WriteFile, which never raises.

use crate::ffi::*;
use core::ffi::c_void;

static mut G_LOG: HANDLE = core::ptr::null_mut();
static mut LOG_USED: u32 = 0;
static mut LOG_T0: u32 = 0;
const LOG_BUDGET: u32 = 64 * 1024 * 1024;

/// Append a timestamp ("t=NNNNNNN ") plus `s` to the shim log file.
pub fn log_raw(s: &[u8]) {
    unsafe {
        if G_LOG.is_null() {
            G_LOG = CreateFileA(
                b"Z:\\tmp\\opencode\\ayodance-shim\\shim.log\0".as_ptr(),
                GENERIC_WRITE,
                0x1 | 0x2, // FILE_SHARE_READ | FILE_SHARE_WRITE
                core::ptr::null(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            );
        }
        if G_LOG.is_null() || G_LOG == INVALID_HANDLE_VALUE {
            return;
        }
        if LOG_USED > LOG_BUDGET {
            return;
        }
        let mut len = s.len() as u32;
        if LOG_USED + len > LOG_BUDGET {
            len = LOG_BUDGET - LOG_USED;
        }
        LOG_USED += len;

        if LOG_T0 == 0 {
            LOG_T0 = GetTickCount();
        }
        let mut v = GetTickCount().wrapping_sub(LOG_T0);
        let mut ts = [0u8; 10];
        ts[0] = b't';
        ts[1] = b'=';
        let mut d = [0u8; 7];
        for i in 0..7 {
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        for i in 0..7 {
            ts[2 + i] = d[6 - i];
        }
        ts[9] = b' ';
        let mut written: DWORD = 0;
        WriteFile(G_LOG, ts.as_ptr() as *const c_void, 10, &mut written, core::ptr::null_mut());
        WriteFile(
            G_LOG,
            s.as_ptr() as *const c_void,
            len,
            &mut written,
            core::ptr::null_mut(),
        );
    }
}

pub fn log_str(s: &str) {
    log_raw(s.as_bytes());
}

/// Milliseconds since the first log line (same clock as the t= log
/// prefix). Used to timestamp rolling-buffer entries.
pub fn log_now_ms() -> u32 {
    unsafe {
        if LOG_T0 == 0 {
            LOG_T0 = GetTickCount();
        }
        GetTickCount().wrapping_sub(LOG_T0)
    }
}

/// Push everything written so far to disk. WriteFile on Wine is
/// normally unbuffered, but FlushFileBuffers makes the guarantee
/// explicit at points where the process may die immediately after
/// (heartbeat handling, exit hooks).
pub fn flush_log() {
    unsafe {
        if !G_LOG.is_null() && G_LOG != INVALID_HANDLE_VALUE {
            FlushFileBuffers(G_LOG);
        }
    }
}

/// Append `s` to `buf` at `pos` (bounds-checked, silent truncation like the
/// C fixed buffers this replaces).
pub fn put(buf: &mut [u8], pos: &mut usize, s: &[u8]) {
    for &b in s {
        if *pos < buf.len() {
            buf[*pos] = b;
            *pos += 1;
        }
    }
}

pub fn put_str(buf: &mut [u8], pos: &mut usize, s: &str) {
    put(buf, pos, s.as_bytes());
}

pub fn put_byte(buf: &mut [u8], pos: &mut usize, b: u8) {
    if *pos < buf.len() {
        buf[*pos] = b;
        *pos += 1;
    }
}

pub fn put_hex(buf: &mut [u8], pos: &mut usize, v: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut i: i32 = 28;
    while i >= 0 {
        put_byte(buf, pos, HEX[((v >> i) & 0xF) as usize]);
        i -= 4;
    }
}

/// Terminate the built line with '\n' and write it.
pub fn emit(buf: &[u8], pos: usize) {
    let mut p = pos;
    // copy into a scratch via log_raw on the slice (no NUL needed there)
    let _ = &mut p;
    let mut owned = [0u8; 512];
    let n = pos.min(owned.len().saturating_sub(1));
    owned[..n].copy_from_slice(&buf[..n]);
    owned[n] = b'\n';
    log_raw(&owned[..n + 1]);
}

pub fn env_var(name: &[u8]) -> Option<[u8; 8]> {
    let mut flag = [0u8; 8];
    let n = unsafe { GetEnvironmentVariableA(name.as_ptr(), flag.as_mut_ptr(), flag.len() as DWORD) };
    if n == 0 {
        None
    } else {
        Some(flag)
    }
}

pub fn env_flag(name: &[u8]) -> bool {
    env_var(name).is_some()
}

/// Release-default feature gate: on unless the AYODANCE_NO_<name> var is
/// set, or AYODANCE_<name>=0. Mirrors the C++ EnvDefaultOn.
pub fn env_default_on(on_name: &[u8], off_name: &[u8]) -> bool {
    if let Some(flag) = env_var(on_name) {
        return !(flag[0] == b'0' && flag[1] == 0);
    }
    if env_var(off_name).is_some() {
        return false;
    }
    true
}

pub fn log_bytes(tag: &str, addr: u32, len: u32) {
    unsafe {
        let b = addr as *const u8;
        if IsBadReadPtr(b as *const c_void, len as usize) != FALSE {
            log_str("AYODANCE_SHIM  code dump unreadable\n");
            return;
        }
        let mut off = 0u32;
        while off < len {
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
            put_str(&mut line, &mut p, tag);
            put_byte(&mut line, &mut p, b'+');
            put_hex(&mut line, &mut p, off);
            put_byte(&mut line, &mut p, b':');
            let mut j = 0u32;
            while j < 16 && off + j < len {
                let byte = *b.add((off + j) as usize);
                put_byte(&mut line, &mut p, b' ');
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(byte >> 4) as usize]);
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(byte & 0xF) as usize]);
                j += 1;
            }
            emit(&line, p);
            off += 16;
        }
    }
}

pub fn log_hex(tag: &str, addr: u32) {
    unsafe {
        let b = addr as *const u8;
        if IsBadReadPtr(b as *const c_void, 48) != FALSE {
            return;
        }
        let mut i = 0i32;
        while i < 48 {
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
            put_str(&mut line, &mut p, tag);
            put_byte(&mut line, &mut p, b'+');
            put_hex(&mut line, &mut p, i as u32);
            put_byte(&mut line, &mut p, b':');
            for j in 0..16 {
                let byte = *b.add((i + j) as usize);
                put_byte(&mut line, &mut p, b' ');
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(byte >> 4) as usize]);
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(byte & 0xF) as usize]);
            }
            emit(&line, p);
            i += 16;
        }
    }
}

/// One dword of live data, so client state can be read from the log.
pub fn log_dword(tag: &str, addr: u32) {
    unsafe {
        let mut line = [0u8; 160];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, tag);
        put_str(&mut line, &mut p, " @");
        put_hex(&mut line, &mut p, addr);
        put_str(&mut line, &mut p, " = ");
        if IsBadReadPtr(addr as *const c_void, 4) != FALSE {
            put_str(&mut line, &mut p, "unreadable");
        } else {
            put_hex(&mut line, &mut p, *(addr as *const u32));
        }
        emit(&line, p);
    }
}

/// One-line memory-map fact for an address: state, protect, region size.
pub fn log_mem(tag: &str, addr: u32) {
    unsafe {
        let mut mbi = MEMORY_BASIC_INFORMATION {
            base_address: core::ptr::null_mut(),
            allocation_base: core::ptr::null_mut(),
            allocation_protect: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            typ: 0,
        };
        let mut line = [0u8; 160];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, tag);
        put_byte(&mut line, &mut p, b'=');
        put_hex(&mut line, &mut p, addr);
        if VirtualQuery(
            (addr & !0xFFF) as *const c_void,
            &mut mbi,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        ) == 0
        {
            put_str(&mut line, &mut p, " query-failed");
            emit(&line, p);
            return;
        }
        put_str(&mut line, &mut p, " state=");
        put_hex(&mut line, &mut p, mbi.state);
        put_str(&mut line, &mut p, " prot=");
        put_hex(&mut line, &mut p, mbi.protect);
        put_str(&mut line, &mut p, " base=");
        put_hex(&mut line, &mut p, mbi.allocation_base as u32);
        put_str(&mut line, &mut p, " rsize=");
        put_hex(&mut line, &mut p, mbi.region_size as u32);
        emit(&line, p);
    }
}

pub fn log_ptr_module(tag: &str, addr: u32) {
    unsafe {
        let mut md: HMODULE = core::ptr::null_mut();
        let mut path = [0u8; 260];
        let mut line = [0u8; 400];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, tag);
        put_str(&mut line, &mut p, " = ");
        put_hex(&mut line, &mut p, addr);
        put_str(&mut line, &mut p, " module=");
        if addr == 0
            || GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                addr as *const u8,
                &mut md,
            ) == FALSE
        {
            put_str(&mut line, &mut p, "none");
        } else if GetModuleFileNameA(md, path.as_mut_ptr(), path.len() as DWORD) == 0 {
            put_str(&mut line, &mut p, "unnamed");
        } else {
            let mut i = 0usize;
            while path[i] != 0 && p < line.len() - 4 {
                put_byte(&mut line, &mut p, path[i]);
                i += 1;
            }
        }
        emit(&line, p);
    }
}

pub fn log_frames(frames: &[u32]) {
    unsafe {
        for (i, &fr) in frames.iter().enumerate() {
            let mut md: HMODULE = core::ptr::null_mut();
            let mut name = [0u8; 260];
            let mut base: Option<usize> = None;
            let mut line = [0u8; 160];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  [");
            put_byte(&mut line, &mut p, b'0' + ((i / 10) % 10) as u8);
            put_byte(&mut line, &mut p, b'0' + (i % 10) as u8);
            put_str(&mut line, &mut p, "] ");
            put_hex(&mut line, &mut p, fr);
            put_byte(&mut line, &mut p, b' ');
            if GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                fr as *const u8,
                &mut md,
            ) != FALSE
                && !md.is_null()
                && GetModuleFileNameA(md, name.as_mut_ptr(), name.len() as DWORD) != 0
            {
                let mut s = 0usize;
                for q in 0..name.len() {
                    if name[q] == b'\\' {
                        s = q + 1;
                    }
                    if name[q] == 0 {
                        break;
                    }
                }
                base = Some(s);
            }
            match base {
                Some(s) => {
                    let mut k = s;
                    while name[k] != 0 && k < name.len() {
                        put_byte(&mut line, &mut p, name[k]);
                        k += 1;
                    }
                }
                None => put_str(&mut line, &mut p, "?"),
            }
            emit(&line, p);
        }
    }
}
