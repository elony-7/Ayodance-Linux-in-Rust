// SPDX-License-Identifier: LGPL-2.1-or-later
//! Export/vtable patching + variable-length trampolines.
//! Port of MakeTrampolineVar/InsnLen/PatchExport/PatchVtableSlot.

use crate::ffi::*;
use core::ffi::c_void;

/// Length of one machine-code instruction at `c`, or 0 if unsupported.
/// Mirrors the C++ InsnLen (prologue forms only).
pub fn insn_len(c: *const u8) -> usize {
    unsafe {
        let b0 = *c;
        if (0x50..=0x5F).contains(&b0) {
            return 1;
        }
        // ModRM forms: mov/store/load (89/8B/8D) and xor (33,
        // soak #27: 33 F6 in 0x5A2550/0x5A24C0 prologues). mod==0
        // rm==5 is disp32 (8B 0D/35 <imm32> in 0x543390/0x6A5EF0
        // prologues); mod==0 rm==4 is SIB (disp32 iff SIB base==5:
        // opcode+ModRM+SIB+disp32 = 7B total).
        if b0 == 0x89 || b0 == 0x8B || b0 == 0x8D || b0 == 0x33 {
            let modrm = *c.add(1);
            let mode = modrm >> 6;
            let rm = modrm & 7;
            if mode == 3 {
                return 2;
            } else if mode == 1 {
                return if rm == 4 { 4 } else { 3 };
            } else if mode == 2 {
                return if rm == 4 { 7 } else { 6 };
            } else if rm == 5 {
                return 6;
            } else if rm == 4 {
                let sib = *c.add(2);
                return if sib & 7 == 5 { 7 } else { 3 };
            }
            return 2;
        }
        // FF /r group (push [ebp+8], call/jmp [mem], inc/dec, ...):
        // same ModRM addressing lengths as the mov group (soak #31:
        // 0xCC5C3E starts 55 8B EC FF 75 08 ...).
        if b0 == 0xFF {
            let modrm = *c.add(1);
            let mode = modrm >> 6;
            let rm = modrm & 7;
            if mode == 3 {
                return 2;
            } else if mode == 1 {
                return if rm == 4 { 4 } else { 3 };
            } else if mode == 2 {
                return if rm == 4 { 7 } else { 6 };
            } else if rm == 5 {
                return 6;
            } else if rm == 4 {
                let sib = *c.add(2);
                return if sib & 7 == 5 { 7 } else { 3 };
            }
            return 2;
        }
        if b0 == 0x83 && (*c.add(1) & 0xC0) == 0xC0 {
            return 3;
        }
        if b0 == 0x81 && (*c.add(1) & 0xC0) == 0xC0 {
            return 6;
        }
        if b0 == 0xE8 || b0 == 0x68 {
            return 5;
        }
        // SEH prologue forms (soak #25): push imm8 (6A FF),
        // mov eax,[imm32] moffs (A1/A3), segment prefix on the
        // following instruction (64 A1 .. = mov eax,fs:[0], 6B).
        if b0 == 0x6A {
            return 2;
        }
        if b0 == 0xA1 || b0 == 0xA3 {
            return 5;
        }
        if b0 == 0x64 || b0 == 0x65 {
            let inner = insn_len(c.add(1));
            return if inner != 0 { inner + 1 } else { 0 };
        }
        if b0 == 0x90 {
            return 1;
        }
        if (0xB8..=0xBF).contains(&b0) {
            return 5;
        }
        if b0 == 0x60 || b0 == 0x61 {
            return 1;
        }
        0
    }
}

/// Replay whole prologue instructions (>= 5 bytes) into a fresh trampoline
/// that jumps back into `target`. Returns null on failure.
pub fn make_trampoline_var(target: *const c_void) -> *mut c_void {
    unsafe {
        if target.is_null() || IsBadReadPtr(target, 8) != FALSE {
            return core::ptr::null_mut();
        }
        let code = target as *const u8;
        // Wine builtin spec stubs are a single indirect/relative jmp:
        // FF 25 <abs32> (jmp *IAT slot; the operand is absolute, so
        // the bytes copy verbatim to any address) or E9 <rel32>
        // (recompute the displacement for the trampoline address).
        // The generic length decoder below cannot handle either.
        if code.read() == 0xFF && code.add(1).read() == 0x25 {
            let tr = VirtualAlloc(
                core::ptr::null_mut(),
                32,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            ) as *mut u8;
            if tr.is_null() {
                return core::ptr::null_mut();
            }
            for i in 0..6 {
                *tr.add(i) = *code.add(i);
            }
            let mut old: DWORD = 0;
            VirtualProtect(tr as *mut c_void, 32, PAGE_EXECUTE_READ, &mut old);
            FlushInstructionCache(GetCurrentProcess(), tr as *const c_void, 32);
            return tr as *mut c_void;
        }
        if code.read() == 0xE9 {
            let rel0 = *(code.add(1) as *const i32);
            let dest = (target as usize)
                .wrapping_add(5)
                .wrapping_add(rel0 as usize);
            let tr = VirtualAlloc(
                core::ptr::null_mut(),
                32,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            ) as *mut u8;
            if tr.is_null() {
                return core::ptr::null_mut();
            }
            let rel = dest.wrapping_sub(tr as usize + 5) as u32;
            *tr = 0xE9;
            *tr.add(1) = rel as u8;
            *tr.add(2) = (rel >> 8) as u8;
            *tr.add(3) = (rel >> 16) as u8;
            *tr.add(4) = (rel >> 24) as u8;
            let mut old: DWORD = 0;
            VirtualProtect(tr as *mut c_void, 32, PAGE_EXECUTE_READ, &mut old);
            FlushInstructionCache(GetCurrentProcess(), tr as *const c_void, 32);
            return tr as *mut c_void;
        }
        let mut stolen = 0usize;
        while stolen < 5 {
            let n = insn_len(code.add(stolen));
            if n == 0 {
                return core::ptr::null_mut();
            }
            stolen += n;
        }
        if stolen > 8 {
            return core::ptr::null_mut();
        }
        let tr = VirtualAlloc(
            core::ptr::null_mut(),
            32,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;
        if tr.is_null() {
            return core::ptr::null_mut();
        }
        for i in 0..stolen {
            *tr.add(i) = *code.add(i);
        }
        let rel = (target as usize + stolen)
            .wrapping_sub(tr as usize + stolen + 5) as u32;
        *tr.add(stolen) = 0xE9;
        *tr.add(stolen + 1) = rel as u8;
        *tr.add(stolen + 2) = (rel >> 8) as u8;
        *tr.add(stolen + 3) = (rel >> 16) as u8;
        *tr.add(stolen + 4) = (rel >> 24) as u8;
        let mut old: DWORD = 0;
        VirtualProtect(tr as *mut c_void, 32, PAGE_EXECUTE_READ, &mut old);
        FlushInstructionCache(GetCurrentProcess(), tr as *const c_void, 32);
        tr as *mut c_void
    }
}

/// Like make_trampoline_var but allows whole-instruction steals of
/// up to 16 bytes (for functions with large stack frames whose
/// prologue exceeds the 8-byte cap, e.g. sub esp,0x1C8 after a
/// push-ebp). Rejects prefixes starting with a relative branch,
/// call or jmp, whose replay from the trampoline address would
/// change semantics. Callers patching the entry must NOP-fill
/// bytes 5..stolen after the 5-byte entry jmp.
pub fn make_trampoline_big(target: *const c_void) -> *mut c_void {
    unsafe {
        if target.is_null() || IsBadReadPtr(target, 24) != FALSE {
            return core::ptr::null_mut();
        }
        let code = target as *const u8;
        let b0 = code.read();
        if b0 == 0xE8 || b0 == 0xE9 || b0 == 0xEB || b0 == 0xFF || (0x70..=0x7F).contains(&b0) {
            return core::ptr::null_mut();
        }
        if b0 == 0x0F {
            let b1 = code.add(1).read();
            if (0x80..=0x8F).contains(&b1) {
                return core::ptr::null_mut();
            }
        }
        let mut stolen = 0usize;
        while stolen < 5 {
            let n = insn_len(code.add(stolen));
            if n == 0 {
                return core::ptr::null_mut();
            }
            stolen += n;
            if stolen > 24 {
                return core::ptr::null_mut();
            }
        }
        let tr = VirtualAlloc(
            core::ptr::null_mut(),
            64,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;
        if tr.is_null() {
            return core::ptr::null_mut();
        }
        for i in 0..stolen {
            *tr.add(i) = *code.add(i);
        }
        let rel = (target as usize + stolen)
            .wrapping_sub(tr as usize + stolen + 5) as u32;
        *tr.add(stolen) = 0xE9;
        *tr.add(stolen + 1) = rel as u8;
        *tr.add(stolen + 2) = (rel >> 8) as u8;
        *tr.add(stolen + 3) = (rel >> 16) as u8;
        *tr.add(stolen + 4) = (rel >> 24) as u8;
        let mut old: DWORD = 0;
        VirtualProtect(tr as *mut c_void, 64, PAGE_EXECUTE_READ, &mut old);
        FlushInstructionCache(GetCurrentProcess(), tr as *const c_void, 64);
        tr as *mut c_void
    }
}

/// Overwrite the first 5 bytes of an exported function with a jmp to ours.
pub fn patch_export(module: HMODULE, name: &[u8], replacement: *const c_void) {
    unsafe {
        if module.is_null() {
            return;
        }
        let target = GetProcAddress(module, name.as_ptr());
        if target.is_null() {
            return;
        }
        let code = target as *mut u8;
        let rel = (replacement as usize)
            .wrapping_sub(target as usize + 5) as u32;
        let mut old: DWORD = 0;
        VirtualProtect(target as *mut c_void, 16, PAGE_EXECUTE_READWRITE, &mut old);
        *code = 0xE9;
        *code.add(1) = rel as u8;
        *code.add(2) = (rel >> 8) as u8;
        *code.add(3) = (rel >> 16) as u8;
        *code.add(4) = (rel >> 24) as u8;
        VirtualProtect(target as *mut c_void, 16, old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), target, 16);
        crate::log::log_str("AYODANCE_SHIM  export hook installed\n");
    }
}

/// Patch one vtable slot in place (used for genuine and copied vtables).
pub fn patch_vtable_slot(vtbl: *mut c_void, slot: usize, hook: *const c_void) {
    unsafe {
        if vtbl.is_null() {
            return;
        }
        let slotp = (vtbl as *mut usize).add(slot);
        let mut old: DWORD = 0;
        VirtualProtect(slotp as *mut c_void, 4, PAGE_READWRITE, &mut old);
        *slotp = hook as usize;
        VirtualProtect(slotp as *mut c_void, 4, old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), slotp as *const c_void, 4);
    }
}

pub fn bytes_at(addr: u32, off: u32) -> u8 {
    unsafe { *(addr.wrapping_add(off) as *const u8) }
}
