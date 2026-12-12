// SPDX-License-Identifier: LGPL-2.1-or-later
//! Vectored exception handler + in-process repairs.
//! Port of ShimHandler/ShimHandlerInner and every TryRepair*/helper in the
//! C++ proxy, same order and same gates.

use crate::ffi::*;
use crate::log::*;
use core::ffi::c_void;

const MEM_FREE: DWORD = 0x0001_0000;
const EXCEPTION_PRIV_INSTRUCTION: DWORD = 0xC000_0096;
const DBG_PRINTEXCEPTION_C: DWORD = 0x4000_0006;
const WATCH_ADDR: u32 = 0x10CC_F800;

static mut G_IN_HANDLER: LONG = 0;

pub fn watch_cell(when: &str) {
    unsafe {
        if IsBadReadPtr(WATCH_ADDR as *const c_void, 16) != FALSE {
            return;
        }
        let v = *(WATCH_ADDR as *const u32);
        let mut line = [0u8; 160];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  watch[");
        put_str(&mut line, &mut p, when);
        put_str(&mut line, &mut p, "] ops=");
        put_hex(&mut line, &mut p, v);
        put_str(&mut line, &mut p, " dev_parent+4=");
        put_hex(&mut line, &mut p, *(WATCH_ADDR as *const u32).add(1));
        emit(&line, p);
    }
}

/// Locate &d3d9_wined3d_device_parent_ops at runtime: the unique
/// `mov DWORD PTR [reg+8], imm32` store into .rdata whose target is a
/// table of four pointers into d3d9's .text.
pub fn find_device_parent_ops() -> u32 {
    static mut CACHED: u32 = 0;
    unsafe {
        if CACHED != 0 {
            return CACHED;
        }
        let base = GetModuleHandleA(b"d3d9.dll\0".as_ptr()) as *const u8;
        if base.is_null() || IsBadReadPtr(base as *const c_void, 64) != FALSE {
            return 0;
        }
        if *(base as *const u16) != 0x5A4D {
            // IMAGE_DOS_SIGNATURE is read as u16 'MZ' (0x5A4D little-endian)
            if *(base as *const u32) & 0xFFFF != 0x5A4D {
                return 0;
            }
        }
        let e_lfanew = *(base.add(0x3C) as *const i32);
        if e_lfanew <= 0 {
            return 0;
        }
        let nt = base.add(e_lfanew as usize);
        if IsBadReadPtr(nt as *const c_void, 24) != FALSE {
            return 0;
        }
        if *(nt as *const u32) != 0x0000_4550 {
            return 0;
        }
        let nsec = *(nt.add(6) as *const u16) as usize;
        // IMAGE_FIRST_SECTION: optional header follows the 20-byte file
        // header (offset 24 from NT headers start); sections come after it.
        let size_opt = *(nt.add(20) as *const u16) as usize;
        let sec = nt.add(24 + size_opt);
        let (mut tlo, mut thi, mut rlo, mut rhi) = (
            core::ptr::null::<u8>(),
            core::ptr::null::<u8>(),
            core::ptr::null::<u8>(),
            core::ptr::null::<u8>(),
        );
        for i in 0..nsec {
            let s = sec.add(i * 40);
            let name = core::slice::from_raw_parts(s, 8);
            let vsize = *(s.add(8) as *const u32) as usize;
            let vaddr = *(s.add(12) as *const u32) as usize;
            if name.starts_with(b".text") {
                tlo = base.add(vaddr);
                thi = tlo.add(vsize);
            }
            if name.starts_with(b".rdata") {
                rlo = base.add(vaddr);
                rhi = rlo.add(vsize);
            }
        }
        if tlo.is_null() || rlo.is_null() || IsBadReadPtr(tlo as *const c_void, thi as usize - tlo as usize) != FALSE {
            return 0;
        }
        let mut p = tlo;
        while (p as usize) + 8 < thi as usize {
            let b0 = *p;
            let b1 = *p.add(1);
            let b2 = *p.add(2);
            if b0 == 0xC7 && (b1 & 0xC0) == 0x40 && b2 == 0x08 {
                let imm = *(p.add(3) as *const u32);
                if (imm as usize) >= rlo as usize && (imm as usize) + 16 <= rhi as usize {
                    let t = imm as *const u32;
                    let mut k = 0;
                    while k < 4 {
                        let tv = *t.add(k);
                        if (tv as usize) < tlo as usize || (tv as usize) >= thi as usize {
                            break;
                        }
                        k += 1;
                    }
                    if k == 4 {
                        CACHED = imm;
                        return imm;
                    }
                }
            }
            p = p.add(1);
        }
        0
    }
}

pub fn log_args_at(ctx: &CONTEXT) {
    unsafe {
        if IsBadReadPtr(ctx.ebp as *const c_void, 0x40) != FALSE {
            return;
        }
        let mut line = [0u8; 240];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  args ebp+8..");
        for i in 2..14 {
            put_byte(&mut line, &mut p, b' ');
            put_hex(&mut line, &mut p, *((ctx.ebp as *const u32).add(i)));
        }
        emit(&line, p);
    }
}

pub fn find_in(base: u32, value: u32, tag: &str) {
    unsafe {
        if base == 0 || IsBadReadPtr(base as *const c_void, 0x90) != FALSE {
            return;
        }
        let w = base as *const u32;
        for i in 0..(0x90 / 4) {
            if *w.add(i) == value {
                let mut line = [0u8; 128];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
                put_str(&mut line, &mut p, tag);
                put_byte(&mut line, &mut p, b'+');
                put_hex(&mut line, &mut p, (i * 4) as u32);
                put_str(&mut line, &mut p, " == ");
                put_hex(&mut line, &mut p, value);
                emit(&line, p);
            }
        }
    }
}

pub fn in_wined3d(eip: u32) -> bool {
    static mut W3D: HMODULE = core::ptr::null_mut();
    unsafe {
        if W3D.is_null() {
            W3D = GetModuleHandleA(b"wined3d.dll\0".as_ptr());
        }
        if W3D.is_null() {
            return false;
        }
        let mut md: HMODULE = core::ptr::null_mut();
        if GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            eip as *const u8,
            &mut md,
        ) == FALSE
        {
            return false;
        }
        md == W3D
    }
}

/// True when the faulting instruction lives in kernel32/ntdll.
/// Faults there are usually deliberate SEH probes (IsBadReadPtr
/// and friends, ours or the game's): a VEH runs before SEH, so
/// repairing registers and continuing corrupts the probe result.
/// Those faults must fall through to the SEH handler untouched.
pub fn in_kernel32_or_ntdll(eip: u32) -> bool {
    static mut K32: u32 = 0;
    static mut NTDLL: u32 = 0;
    unsafe {
        if K32 == 0 {
            K32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr()) as u32;
            NTDLL = GetModuleHandleA(b"ntdll.dll\0".as_ptr()) as u32;
        }
        if eip == 0 {
            return false;
        }
        let mut md: HMODULE = core::ptr::null_mut();
        if GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            eip as *const u8,
            &mut md,
        ) == FALSE
            || md.is_null()
        {
            return false;
        }
        let b = md as u32;
        (K32 != 0 && b == K32) || (NTDLL != 0 && b == NTDLL)
    }
}

pub fn addr_in_module(addr: u32) -> bool {
    unsafe {
        if addr == 0 {
            return false;
        }
        let mut md: HMODULE = core::ptr::null_mut();
        GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            addr as *const u8,
            &mut md,
        ) != FALSE
            && !md.is_null()
    }
}

static mut G_SYS_AV_LOGGED: u32 = 0;
fn sys_av_full_log() -> bool {
    unsafe {
        if G_SYS_AV_LOGGED < 3 {
            G_SYS_AV_LOGGED += 1;
            true
        } else {
            false
        }
    }
}

/// Per-faulting-EIP cap on the expensive avsite/stackcode dumps
/// (the wined3d read faults alone produced thousands).
static mut G_AV_EIP_TABLE: [(u32, u32); 32] = [(0, 0); 32];
static mut G_AV_EIP_NEXT: usize = 0;
fn av_dump_allowed(eip: u32) -> bool {
    unsafe {
        for slot in G_AV_EIP_TABLE.iter_mut() {
            if slot.0 == eip {
                slot.1 += 1;
                return slot.1 <= 8;
            }
        }
        let idx = G_AV_EIP_NEXT % 32;
        G_AV_EIP_NEXT += 1;
        G_AV_EIP_TABLE[idx] = (eip, 1);
        true
    }
}

static mut G_ZERO_PAGES: u32 = 0;

pub fn commit_zero_page(addr: usize) -> bool {
    unsafe {
        let page = (addr & !0xFFF) as *mut c_void;
        // Disabled in the C++ original ("masked real faults"): keep parity.
        if G_ZERO_PAGES >= 0 {
            return false;
        }
        #[allow(unreachable_code)]
        {
            let mut mbi = MEMORY_BASIC_INFORMATION {
                base_address: core::ptr::null_mut(),
                allocation_base: core::ptr::null_mut(),
                allocation_protect: 0,
                region_size: 0,
                state: 0,
                protect: 0,
                typ: 0,
            };
            if VirtualQuery(page, &mut mbi, core::mem::size_of::<MEMORY_BASIC_INFORMATION>()) == 0 {
                return false;
            }
            if mbi.state != MEM_FREE {
                return false;
            }
            if VirtualAlloc(page, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE).is_null() {
                return false;
            }
            G_ZERO_PAGES += 1;
            log_str("AYODANCE_SHIM  committed zero page for uncommitted read\n");
            true
        }
    }
}

fn current_esp() -> u32 {
    let v: u32;
    unsafe {
        core::arch::asm!("mov {0:e}, esp", out(reg) v);
    }
    v
}

pub fn log_game_frames(tag: &str) {
    unsafe {
        let sp = current_esp() as *const u32;
        let mut line = [0u8; 200];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, tag);
        let (lo, hi) = (0x401000u32, 0x00d40000u32);
        let mut printed = 0;
        for i in 0..96 {
            if printed >= 8 {
                break;
            }
            if IsBadReadPtr(sp.add(i) as *const c_void, 4) != FALSE {
                break;
            }
            let v = *sp.add(i);
            if v < lo || v >= hi {
                continue;
            }
            put_byte(&mut line, &mut p, b' ');
            put_hex(&mut line, &mut p, v);
            printed += 1;
        }
        emit(&line, p);
    }
}

pub fn log_audition_stack(tag: &str) {
    unsafe {
        let sp = current_esp() as *const u32;
        let mut line = [0u8; 320];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, tag);
        let (lo, hi) = (0x00400000u32, 0x043f0000u32);
        let mut printed = 0;
        for i in 2..96 {
            if printed >= 10 {
                break;
            }
            if IsBadReadPtr(sp.add(i) as *const c_void, 4) != FALSE {
                break;
            }
            let v = *sp.add(i);
            if v < lo || v >= hi {
                continue;
            }
            put_byte(&mut line, &mut p, b' ');
            put_hex(&mut line, &mut p, v);
            printed += 1;
        }
        emit(&line, p);
    }
}

extern "system" fn shim_cs_stub() -> *mut c_void {
    static mut SCRATCH: [u8; 0x400] = [0; 0x400];
    unsafe { SCRATCH.as_mut_ptr() as *mut c_void }
}

static mut G_CS_OPS: [*mut c_void; 32] = [core::ptr::null_mut(); 32];
static mut G_FAKE_STATE: *mut c_void = core::ptr::null_mut();

pub fn resurrect_dead_cs(cs: u32, device: u32) -> bool {
    unsafe {
        if cs == 0 {
            return false;
        }
        let page = VirtualAlloc(
            (cs & !0xFFF) as *mut c_void,
            0x2000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if page.is_null() {
            return false;
        }
        if G_FAKE_STATE.is_null() {
            G_FAKE_STATE = VirtualAlloc(
                core::ptr::null_mut(),
                0x3000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
        }
        for slot in G_CS_OPS.iter_mut() {
            *slot = shim_cs_stub as *const c_void as *mut c_void;
        }
        *(cs as *mut u32) = G_CS_OPS.as_ptr() as u32;
        *((cs + 4) as *mut u32) = device;
        *((cs + 8) as *mut u32) = G_FAKE_STATE as u32;
        let mut line = [0u8; 96];
        let mut q = 0usize;
        put_str(&mut line, &mut q, "AYODANCE_SHIM  resurrected dead cs at ");
        put_hex(&mut line, &mut q, cs);
        emit(&line, q);
        true
    }
}

pub fn repair_dead_texture_decref(ctx: &mut CONTEXT) -> bool {
    static mut W3D: HMODULE = core::ptr::null_mut();
    unsafe {
        if W3D.is_null() {
            W3D = GetModuleHandleA(b"wined3d.dll\0".as_ptr());
        }
        if W3D.is_null() {
            return false;
        }
        let code = ctx.eip as *const u8;
        let base = W3D as u32;
        if ctx.eip < base || ctx.eip >= base + 0x200000 {
            return false;
        }
        if IsBadReadPtr(code as *const c_void, 6) != FALSE {
            return false;
        }
        if !(code.read() == 0x8B
            && code.add(1).read() == 0x8A
            && code.add(2).read() == 0x80
            && code.add(3).read() == 0x1C)
        {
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
        if VirtualQuery(
            (ctx.edx & !0xFFF) as *const c_void,
            &mut mbi,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        ) == 0
        {
            return false;
        }
        if mbi.state != MEM_FREE {
            return false;
        }
        let mut device = 0u32;
        if IsBadReadPtr((ctx.ebx + 0x10) as *const c_void, 4) == FALSE {
            device = *((ctx.ebx + 0x10) as *const u32);
        }
        resurrect_dead_cs(ctx.edx, device)
    }
}

pub fn log_access_violation(rec: &EXCEPTION_RECORD, ctx: &CONTEXT) {
    unsafe {
        let mut line = [0u8; 128];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  AV eip=");
        put_hex(&mut line, &mut p, ctx.eip);
        put_str(&mut line, &mut p, " esp=");
        put_hex(&mut line, &mut p, ctx.esp);
        if rec.number_parameters >= 2 {
            put_str(
                &mut line,
                &mut p,
                if rec.exception_information[0] != 0 { " write=" } else { " read=" },
            );
            put_hex(&mut line, &mut p, rec.exception_information[1] as u32);
        }
        emit(&line, p);

        if in_wined3d(ctx.eip) {
            let tex = ctx.ebx;
            let mut dev = 0u32;
            let mut cs = 0u32;
            log_hex("ebx", tex);
            if IsBadReadPtr(tex as *const c_void, 0x14) == FALSE {
                dev = *((tex + 0x10) as *const u32);
                log_hex("res.device", dev);
            }
            if dev != 0 && IsBadReadPtr((dev + 0x12d0) as *const c_void, 4) == FALSE {
                cs = *((dev + 0x12d0) as *const u32);
                let mut l2 = [0u8; 128];
                let mut q = 0usize;
                put_str(&mut l2, &mut q, "AYODANCE_SHIM  dev=");
                put_hex(&mut l2, &mut q, dev);
                put_str(&mut l2, &mut q, " dev.cs=");
                put_hex(&mut l2, &mut q, cs);
                emit(&l2, q);
                if cs != 0 && IsBadReadPtr((cs + 0x1c80) as *const c_void, 4) == FALSE {
                    let mut l3 = [0u8; 128];
                    let mut q3 = 0usize;
                    put_str(&mut l3, &mut q3, "AYODANCE_SHIM  cs.thread_id=");
                    put_hex(&mut l3, &mut q3, *((cs + 0x1c80) as *const u32));
                    emit(&l3, q3);
                } else {
                    log_str("AYODANCE_SHIM  cs+0x1c80 unreadable\n");
                }
                log_mem("cs", cs);
                log_mem("cs+0x1c80", cs + 0x1c80);
                log_mem("insn", ctx.eip);
                if IsBadReadPtr(ctx.eip as *const c_void, 12) == FALSE {
                    log_hex("eip", ctx.eip);
                }
            }
        }
        {
            let mut r = [0u8; 160];
            let mut q = 0usize;
            put_str(&mut r, &mut q, "AYODANCE_SHIM  regs eax=");
            put_hex(&mut r, &mut q, ctx.eax);
            put_str(&mut r, &mut q, " ebx=");
            put_hex(&mut r, &mut q, ctx.ebx);
            put_str(&mut r, &mut q, " ecx=");
            put_hex(&mut r, &mut q, ctx.ecx);
            put_str(&mut r, &mut q, " edx=");
            put_hex(&mut r, &mut q, ctx.edx);
            put_str(&mut r, &mut q, " esi=");
            put_hex(&mut r, &mut q, ctx.esi);
            put_str(&mut r, &mut q, " edi=");
            put_hex(&mut r, &mut q, ctx.edi);
            put_str(&mut r, &mut q, " ebp=");
            put_hex(&mut r, &mut q, ctx.ebp);
            emit(&r, q);
        }
        if rec.number_parameters >= 2 && (rec.exception_information[1] as u32) < 0x10000 {
            watch_cell("av");
            log_hex("ecx", ctx.ecx);
            log_args_at(ctx);
            if IsBadReadPtr(ctx.ebp as *const c_void, 0x24) == FALSE {
                let dev = *((ctx.ebp as *const u32).add(7));
                log_hex("dev", dev);
                find_in(dev, ctx.ecx, "dev");
            }
        }

        let mut frames = [0u32; 20];
        let mut n = 0usize;
        frames[n] = ctx.eip;
        n += 1;
        let mut frame = ctx.ebp as *const u32;
        while n < 20 && !frame.is_null() && ((frame as u32) & 3) == 0 {
            if IsBadReadPtr(frame as *const c_void, 8) != FALSE {
                break;
            }
            let next = *frame;
            let ret = *frame.add(1);
            if ret == 0 || ret < 0x10000 {
                break;
            }
            frames[n] = ret;
            n += 1;
            if next <= frame as u32 {
                break;
            }
            frame = next as *const u32;
        }
        log_frames(&frames[..n]);
    }
}

pub fn make_page_writable(addr: usize) -> bool {
    static mut FREED_LOGGED: u32 = 0;
    unsafe {
        let page = (addr & !0xFFF) as *mut c_void;
        let mut old: DWORD = 0;
        if VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &mut old) != FALSE {
            if FREED_LOGGED < 8 {
                log_str("AYODANCE_SHIM  freed rx page -> rwx\n");
            }
            FREED_LOGGED += 1;
            return true;
        }
        if VirtualProtect(page, 0x1000, PAGE_READWRITE, &mut old) != FALSE {
            if FREED_LOGGED < 8 {
                log_str("AYODANCE_SHIM  freed rx page -> rw\n");
            }
            FREED_LOGGED += 1;
            return true;
        }
        false
    }
}

pub fn try_repair_draw_array(ctx: &mut CONTEXT) -> bool {
    static mut FAKE: *mut u8 = core::ptr::null_mut();
    static mut REPAIRS: u32 = 0;
    unsafe {
        let mut exe = GetModuleHandleA(core::ptr::null());
        if exe.is_null() {
            exe = GetModuleHandleA(b"Audition.exe\0".as_ptr());
        }
        if exe.is_null() {
            return false;
        }
        let site = exe as u32 + (0x009C_B3B1 - 0x0040_0000);
        if ctx.eip != site || ctx.eax != 0 {
            return false;
        }
        let code = ctx.eip as *const u8;
        if IsBadReadPtr(code as *const c_void, 3) != FALSE
            || !(code.read() == 0xFF && code.add(1).read() == 0x34 && code.add(2).read() == 0x38)
        {
            return false;
        }
        if FAKE.is_null() {
            FAKE = VirtualAlloc(
                core::ptr::null_mut(),
                0x4000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            ) as *mut u8;
        }
        if FAKE.is_null() {
            return false;
        }
        ctx.eax = FAKE as u32;
        if REPAIRS < 4 {
            log_str("AYODANCE_SHIM  repaired draw array (obj+0x68 null)\n");
        }
        REPAIRS += 1;
        true
    }
}

fn reg_ref<'a>(ctx: &'a mut CONTEXT, i: usize) -> &'a mut u32 {
    match i {
        0 => &mut ctx.ebx,
        1 => &mut ctx.esi,
        2 => &mut ctx.edi,
        3 => &mut ctx.eax,
        4 => &mut ctx.ecx,
        _ => &mut ctx.edx,
    }
}

pub fn try_repair_null_base(ctx: &mut CONTEXT, rec: &EXCEPTION_RECORD) -> bool {
    static mut FAKE: *mut u8 = core::ptr::null_mut();
    static mut REPAIRS: u32 = 0;
    static mut SUPPRESSED: u32 = 0;
    unsafe {
        let fault = rec.exception_information[1] as u32;
        if rec.exception_information[0] != 0 || fault >= 0x1000 {
            return false;
        }
        if in_kernel32_or_ntdll(ctx.eip) {
            return false;
        }
        // Backend masking gate (AYODANCE_UNMASK_BACKEND=1 lets it surface).
        static mut UNMASK: i32 = -1;
        if UNMASK < 0 {
            UNMASK = if env_flag(b"AYODANCE_UNMASK_BACKEND\0") { 1 } else { 0 };
        }
        if UNMASK != 0 {
            let mut md: HMODULE = core::ptr::null_mut();
            if GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                ctx.eip as *const u8,
                &mut md,
            ) != FALSE
                && !md.is_null()
                && (md == GetModuleHandleA(b"wined3d.dll\0".as_ptr())
                    || md == GetModuleHandleA(b"d3d9.dll\0".as_ptr()))
            {
                if SUPPRESSED < 4 {
                    let mut line = [0u8; 128];
                    let mut q = 0usize;
                    put_str(&mut line, &mut q, "AYODANCE_SHIM  null-base suppressed in backend eip=");
                    put_hex(&mut line, &mut q, ctx.eip);
                    emit(&line, q);
                }
                SUPPRESSED += 1;
                return false;
            }
        }
        // NOTE: the C++ original suppresses backend masking UNLESS
        // AYODANCE_UNMASK_BACKEND is set (inverted-sounding name kept for
        // parity: with the env var unset, backend faults are NOT masked
        // only when... see try_repair_null_base in C++: unmask=0 -> goto
        // do_repair, i.e. masking IS applied. Faithful port below.)
        for i in 0..6usize {
            let v = *reg_ref(ctx, i);
            if v < 0x10000 && fault >= v && fault - v < 0x1000 {
                if FAKE.is_null() {
                    FAKE = VirtualAlloc(
                        core::ptr::null_mut(),
                        0x2000,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_READWRITE,
                    ) as *mut u8;
                }
                if FAKE.is_null() {
                    return false;
                }
                *reg_ref(ctx, i) = FAKE as u32;
                if REPAIRS < 8 {
                    let mut line = [0u8; 160];
                    let mut p = 0usize;
                    put_str(&mut line, &mut p, "AYODANCE_SHIM  repaired null base reg=");
                    put_hex(&mut line, &mut p, i as u32);
                    put_str(&mut line, &mut p, " fault=");
                    put_hex(&mut line, &mut p, fault);
                    emit(&line, p);
                }
                REPAIRS += 1;
                return true;
            }
        }
        false
    }
}

pub fn try_repair_dxvk_xadd(ctx: &mut CONTEXT) -> bool {
    static mut REPAIRS: u32 = 0;
    static mut ENABLED: i32 = -1;
    unsafe {
        if ENABLED < 0 {
            ENABLED = if env_flag(b"AYODANCE_DXVK_XADD\0") { 1 } else { 0 };
        }
        if ENABLED == 0 {
            return false;
        }
        let d3d9 = GetModuleHandleA(b"d3d9.dll\0".as_ptr());
        if d3d9.is_null() {
            return false;
        }
        let site = d3d9 as u32 + 0x914C9;
        if ctx.eip != site {
            return false;
        }
        let code = ctx.eip as *const u8;
        if IsBadReadPtr(code as *const c_void, 5) != FALSE
            || !(code.read() == 0xF0
                && code.add(1).read() == 0x0F
                && code.add(2).read() == 0xC1
                && code.add(3).read() == 0x48
                && code.add(4).read() == 0x04)
        {
            return false;
        }
        if ctx.edx != 0
            && IsBadReadPtr(ctx.edx as *const c_void, 4) == FALSE
            && ctx.ebp != 0
            && IsBadReadPtr((ctx.ebp + 8) as *const c_void, 4) == FALSE
        {
            *(ctx.edx as *mut u32) = *((ctx.ebp + 8) as *const u32);
        }
        ctx.eip = site + 11;
        if REPAIRS < 8 {
            log_str("AYODANCE_SHIM  repaired DXVK xadd refcount\n");
        }
        REPAIRS += 1;
        true
    }
}

pub fn try_repair_ops(ctx: &mut CONTEXT, rec: &EXCEPTION_RECORD) -> bool {
    unsafe {
        let fault = rec.exception_information[1] as u32;
        let ops = find_device_parent_ops();
        if ops == 0 || fault >= 0x10000 {
            return false;
        }
        let regs = [ctx.ecx, ctx.eax, ctx.edx, ctx.esi, ctx.edi, ctx.ebx];
        for &base in regs.iter() {
            if base == 0 || base < 0x1000_0000 || base >= 0x4000_0000 {
                continue;
            }
            for off in [0u32, 4] {
                if IsBadReadPtr((base + off) as *const c_void, 4) != FALSE {
                    continue;
                }
                let cell = *((base + off) as *const u32);
                if cell >= 0x10000 {
                    continue;
                }
                if fault < cell || (fault - cell != 8 && fault - cell != 12) {
                    continue;
                }
                let sibling = *((base + (if off != 0 { 0 } else { 4 })) as *const u32);
                if sibling >= 0x10000 {
                    continue;
                }
                *((base + off) as *mut u32) = ops;
                ctx.eax = ops;
                let mut line = [0u8; 192];
                let mut p = 0usize;
                put_str(&mut line, &mut p, "AYODANCE_SHIM  restored device_parent->ops=");
                put_hex(&mut line, &mut p, ops);
                put_str(&mut line, &mut p, " at ");
                put_hex(&mut line, &mut p, base + off);
                put_str(&mut line, &mut p, " (was ");
                put_hex(&mut line, &mut p, cell);
                put_str(&mut line, &mut p, ", fault ");
                put_hex(&mut line, &mut p, fault);
                put_str(&mut line, &mut p, ")\n");
                log_raw(&line[..p]);
                return true;
            }
        }
        false
    }
}

fn shim_handler_inner(info: *mut EXCEPTION_POINTERS) -> LONG {
    unsafe {
        let rec = &mut *(*info).exception_record;
        let ctx = &mut *(*info).context_record;

        if rec.exception_code == 0x8000_0004 {
            // SINGLE_STEP (used by the exit-path tracer; mostly inert here)
            static mut STEPS: u32 = 0;
            if (0x0040_0000..0x0440_0000).contains(&ctx.eip) && STEPS < 3000 {
                let mut line = [0u8; 96];
                let mut q = 0usize;
                put_str(&mut line, &mut q, "AYODANCE_SHIM  step eip=");
                put_hex(&mut line, &mut q, ctx.eip);
                put_str(&mut line, &mut q, " eax=");
                put_hex(&mut line, &mut q, ctx.eax);
                emit(&line, q);
                STEPS += 1;
            }
            if STEPS < 3000 {
                ctx.eflags |= 0x100;
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        if rec.exception_code == EXCEPTION_ACCESS_VIOLATION {
            if rec.number_parameters < 2 {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            let sys_mod = in_kernel32_or_ntdll(ctx.eip);
            if !sys_mod || sys_av_full_log() {
                log_access_violation(rec, ctx);
            }
            if !sys_mod && av_dump_allowed(ctx.eip) {
                if (0x0040_0000..0x0440_0000).contains(&ctx.eip) {
                    log_bytes("avsite", ctx.eip.wrapping_sub(0x40), 0x120);
                } else if (0x0010_0000..0x8000_0000).contains(&ctx.eip) {
                    log_bytes("stackcode", ctx.eip.wrapping_sub(0x20), 0xA0);
                    log_hex("crashstack", ctx.esp);
                }
            }
            if ctx.eip < 0x10000 {
                let mut ebp = ctx.ebp;
                log_hex("crashesp", ctx.esp.wrapping_sub(0x10));
                for i in 0..8 {
                    if ebp == 0 || IsBadReadPtr(ebp as *const c_void, 8) != FALSE {
                        break;
                    }
                    let mut line = [0u8; 128];
                    let mut q = 0usize;
                    put_str(&mut line, &mut q, "AYODANCE_SHIM  crashchain[");
                    put_hex(&mut line, &mut q, i);
                    put_str(&mut line, &mut q, "] ebp=");
                    put_hex(&mut line, &mut q, ebp);
                    put_str(&mut line, &mut q, " ret=");
                    put_hex(&mut line, &mut q, *((ebp + 4) as *const u32));
                    emit(&line, q);
                    ebp = *(ebp as *const u32);
                }
            }

            // kernel32/ntdll faults: hand off to the SEH chain
            // untouched (probe faults must be answered by the
            // prober's own __except, not by our repairs).
            if sys_mod {
                return EXCEPTION_CONTINUE_SEARCH;
            }

            // Call through a NULL function pointer: skip callee, return 0.
            if ctx.eip < 0x10000
                && rec.exception_information[1] as u32 == ctx.eip
                && IsBadReadPtr(ctx.esp as *const c_void, 4) == FALSE
            {
                let ret = *(ctx.esp as *const u32);
                if (0x0040_0000..0x8000_0000).contains(&ret) {
                    static mut SKIPS: u32 = 0;
                    if SKIPS < 20 {
                        let mut line = [0u8; 128];
                        let mut q = 0usize;
                        put_str(&mut line, &mut q, "AYODANCE_SHIM  skipped null call, ret=");
                        put_hex(&mut line, &mut q, ret);
                        emit(&line, q);
                    }
                    SKIPS += 1;
                    // Do not pop [esp]: tail-jmp sites never pushed a slot.
                    ctx.eip = ret;
                    ctx.eax = 0;
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            }
            // Faulting EIP in no module (stack/heap garbage): do
            // not free-write the target page and continue executing
            // data -- that path parked the main thread forever in
            // NtWaitForMultipleObjects. Let SEH take it instead.
            if !addr_in_module(ctx.eip) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            if try_repair_draw_array(ctx) {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if try_repair_dxvk_xadd(ctx) {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if try_repair_ops(ctx, rec) {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if try_repair_null_base(ctx, rec) {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if rec.exception_information[0] == 1 {
                log_hex("edx", ctx.edx);
                log_hex("eax", ctx.eax);
            }
            if rec.exception_information[0] != 1 && repair_dead_texture_decref(ctx) {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if rec.exception_information[0] != 1 {
                return if in_wined3d(ctx.eip)
                    && commit_zero_page(rec.exception_information[1])
                {
                    EXCEPTION_CONTINUE_EXECUTION
                } else {
                    EXCEPTION_CONTINUE_SEARCH
                };
            }
            return if make_page_writable(rec.exception_information[1]) {
                EXCEPTION_CONTINUE_EXECUTION
            } else {
                EXCEPTION_CONTINUE_SEARCH
            };
        }

        if rec.exception_code != EXCEPTION_PRIV_INSTRUCTION {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let ip = ctx.eip as *const u8;
        let port = (ctx.edx & 0xFFFF) as u16;
        if port != 0x5658 && port != 0x5856 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        if IsBadReadPtr(ip as *const c_void, 2) != FALSE {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let b0 = *ip;
        let b1 = *ip.add(1);
        if b0 == 0xED || b0 == 0xEC {
            ctx.eip += 1;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (b0 == 0xE5 || b0 == 0xE4) && (b1 == 0x58 || b1 == 0x56) {
            ctx.eip += 2;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        EXCEPTION_CONTINUE_SEARCH
    }
}

pub extern "system" fn shim_handler(info: *mut EXCEPTION_POINTERS) -> LONG {
    unsafe {
        let code = (*(*info).exception_record).exception_code;
        if code != 0x8000_0004 && interlocked_exchange(&mut G_IN_HANDLER, 1) != 0 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let r = shim_handler_inner(info);
        if code != 0x8000_0004 {
            interlocked_exchange(&mut G_IN_HANDLER, 0);
        }
        r
    }
}
