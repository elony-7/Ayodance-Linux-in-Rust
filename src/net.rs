// SPDX-License-Identifier: LGPL-2.1-or-later
//! Winsock hooks: send/recv logging (AYODANCE_NETLOG) and the optional
//! synchronous-connect shim (AYODANCE_SYNCCONNECT, off by default).
//! Port of the C++ net sections.

use crate::ffi::*;
use crate::hooks::return_address;
use crate::log::*;
use crate::util::*;
use core::ffi::c_void;

#[repr(C)]
pub struct WsaBufRec {
    pub len: u32,
    pub buf: *mut u8,
}

type PfnWsaSend = Option<
    extern "system" fn(usize, *mut WsaBufRec, DWORD, *mut DWORD, DWORD, *mut c_void, *mut c_void) -> i32,
>;
type PfnWsaRecv = Option<
    extern "system" fn(usize, *mut WsaBufRec, DWORD, *mut DWORD, *mut DWORD, *mut c_void, *mut c_void) -> i32,
>;
type PfnSockSR = Option<extern "system" fn(usize, *mut u8, i32, i32) -> i32>;
type PfnSendTo = Option<extern "system" fn(usize, *const u8, i32, i32, *const c_void, i32) -> i32>;
type PfnRecvFrom =
    Option<extern "system" fn(usize, *mut u8, i32, i32, *mut c_void, *mut i32) -> i32>;
type PfnWsaSendTo = Option<
    extern "system" fn(usize, *mut WsaBufRec, DWORD, *mut DWORD, DWORD, *const c_void, i32, *mut c_void, *mut c_void) -> i32,
>;
type PfnWsaRecvFrom = Option<
    extern "system" fn(usize, *mut WsaBufRec, DWORD, *mut DWORD, *mut DWORD, *mut c_void, *mut i32, *mut c_void, *mut c_void) -> i32,
>;
type PfnIoctlSocket = Option<extern "system" fn(usize, LONG, *mut ULONG_PTR) -> i32>;
type PfnGetSockOpt = Option<extern "system" fn(usize, i32, i32, *mut u8, *mut i32) -> i32>;
type PfnWsaIoctl = Option<
    extern "system" fn(usize, DWORD, *mut c_void, DWORD, *mut c_void, DWORD, *mut DWORD, *mut c_void, *mut c_void) -> i32,
>;

static mut G_NET_LOGGED: u32 = 0;
static mut G_REAL_WSA_SEND: PfnWsaSend = None;
static mut G_REAL_WSA_RECV: PfnWsaRecv = None;
static mut G_REAL_SEND: PfnSockSR = None;
static mut G_REAL_RECV: PfnSockSR = None;
static mut G_REAL_SENDTO: PfnSendTo = None;
static mut G_REAL_RECVFROM: PfnRecvFrom = None;
static mut G_REAL_WSA_SENDTO: PfnWsaSendTo = None;
static mut G_REAL_WSA_RECVFROM: PfnWsaRecvFrom = None;
static mut G_REAL_GETSOCKOPT: PfnGetSockOpt = None;
static mut G_REAL_WSAIOCTL: PfnWsaIoctl = None;
static mut G_REAL_IOCTLSOCKET_HOOK: PfnIoctlSocket = None;
static mut G_SOCKOPT_LOGGED: u32 = 0;

// Rolling buffer of the most recent NETLOG packet lines. Every packet
// is mirrored here (in addition to the main log) so the packets just
// before a heartbeat/exit are guaranteed recoverable: dump_net_ring()
// snapshots the ring to net-ring.log on heartbeat-stub calls and on
// exit hooks, independent of the main log's size budget.
pub const NET_RING_SLOTS: usize = 512;
pub const NET_RING_LINE: usize = 256;
static mut NET_RING: [[u8; NET_RING_LINE]; NET_RING_SLOTS] = [[0; NET_RING_LINE]; NET_RING_SLOTS];
static mut NET_RING_LEN: [u16; NET_RING_SLOTS] = [0; NET_RING_SLOTS];
static mut NET_RING_TICK: [u32; NET_RING_SLOTS] = [0; NET_RING_SLOTS];
static mut NET_RING_HEAD: usize = 0;
static mut NET_RING_TOTAL: u32 = 0;

pub fn net_ring_push(line: &[u8], pos: usize) {
    unsafe {
        let slot = NET_RING_HEAD % NET_RING_SLOTS;
        let n = pos.min(NET_RING_LINE - 1);
        NET_RING[slot][..n].copy_from_slice(&line[..n]);
        NET_RING[slot][n] = b'\n';
        NET_RING_LEN[slot] = (n + 1) as u16;
        NET_RING_TICK[slot] = log_now_ms();
        NET_RING_HEAD += 1;
        NET_RING_TOTAL += 1;
    }
}

pub fn dump_net_ring(reason: &str) {
    unsafe {
        let total = NET_RING_TOTAL;
        if total == 0 {
            return;
        }
        // FILE_APPEND_DATA + OPEN_ALWAYS: each dump appends a new
        // snapshot instead of overwriting the previous one, so
        // earlier heartbeat snapshots survive later dumps.
        let f = CreateFileA(
            b"Z:\\tmp\\opencode\\ayodance-shim\\net-ring.log\0".as_ptr(),
            0x0004,
            0x1 | 0x2,
            core::ptr::null(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        );
        if f.is_null() || f == INVALID_HANDLE_VALUE {
            return;
        }
        let mut written: DWORD = 0;
        let mut hdr = [0u8; 256];
        let mut p = 0usize;
        put_str(&mut hdr, &mut p, "AYODANCE_NETRING dump reason=");
        put_str(&mut hdr, &mut p, reason);
        put_str(&mut hdr, &mut p, " total=");
        put_hex(&mut hdr, &mut p, total);
        put_str(&mut hdr, &mut p, " now=");
        put_hex(&mut hdr, &mut p, log_now_ms());
        put_byte(&mut hdr, &mut p, b'\n');
        WriteFile(f, hdr.as_ptr() as *const c_void, p as DWORD, &mut written, core::ptr::null_mut());
        let shown = (total as usize).min(NET_RING_SLOTS);
        let start = NET_RING_HEAD - shown;
        for k in 0..shown {
            let slot = (start + k) % NET_RING_SLOTS;
            let mut v = NET_RING_TICK[slot];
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
            WriteFile(f, ts.as_ptr() as *const c_void, 10, &mut written, core::ptr::null_mut());
            WriteFile(
                f,
                NET_RING[slot].as_ptr() as *const c_void,
                NET_RING_LEN[slot] as DWORD,
                &mut written,
                core::ptr::null_mut(),
            );
        }
        FlushFileBuffers(f);
        CloseHandle(f);
        log_str("AYODANCE_SHIM  net ring dumped to net-ring.log\n");
    }
}

pub fn log_net_buf_array(what: &str, s: usize, bufs: *mut WsaBufRec, count: u32, total: u32) {
    unsafe {
        G_NET_LOGGED += 1;
        let mut line = [0u8; 240];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, what);
        put_str(&mut line, &mut p, " sock=");
        put_hex(&mut line, &mut p, s as u32);
        put_str(&mut line, &mut p, " bufs=");
        put_hex(&mut line, &mut p, count);
        put_str(&mut line, &mut p, " bytes=");
        put_hex(&mut line, &mut p, total);
        put_str(&mut line, &mut p, " data=");
        if !bufs.is_null() && IsBadReadPtr(bufs as *const c_void, core::mem::size_of::<WsaBufRec>()) == FALSE {
            let mut shown = 0i32;
            for i in 0..count {
                if shown >= 150 || p >= line.len() - 4 {
                    break;
                }
                if IsBadReadPtr(bufs as *const c_void, core::mem::size_of::<WsaBufRec>()) != FALSE {
                    break;
                }
                let rec = &*bufs.add(i as usize);
                if rec.buf.is_null() || IsBadReadPtr(rec.buf as *const c_void, 1) != FALSE {
                    break;
                }
                let mut j = 0u32;
                while j < rec.len && shown < 48 && p < line.len() - 3 {
                    let c = *rec.buf.add(j as usize);
                    put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(c >> 4) as usize]);
                    put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(c & 0xF) as usize]);
                    j += 1;
                    shown += 1;
                }
            }
        }
        emit(&line, p);
        net_ring_push(&line, p);
    }
}

extern "system" fn hook_wsa_send(
    s: usize,
    bufs: *mut WsaBufRec,
    count: DWORD,
    sent: *mut DWORD,
    flags: DWORD,
    ovl: *mut c_void,
    comp: *mut c_void,
) -> i32 {
    unsafe {
        let r = G_REAL_WSA_SEND.unwrap()(s, bufs, count, sent, flags, ovl, comp);
        let mut total = 0u32;
        if (r == 0 || r > 0) && !sent.is_null() {
            total = *sent;
        } else if !bufs.is_null()
            && IsBadReadPtr(bufs as *const c_void, core::mem::size_of::<WsaBufRec>()) == FALSE
        {
            for i in 0..count {
                total += (*bufs.add(i as usize)).len;
            }
        }
        log_net_buf_array("WSASend", s, bufs, count, total);
        r
    }
}

extern "system" fn hook_wsa_recv(
    s: usize,
    bufs: *mut WsaBufRec,
    count: DWORD,
    recvd: *mut DWORD,
    flags: *mut DWORD,
    ovl: *mut c_void,
    comp: *mut c_void,
) -> i32 {
    unsafe {
        let r = G_REAL_WSA_RECV.unwrap()(s, bufs, count, recvd, flags, ovl, comp);
        if r == 0 && !recvd.is_null() && *recvd != 0 {
            log_net_buf_array("WSARecv", s, bufs, count, *recvd);
        }
        r
    }
}

pub fn log_net_bytes(what: &str, s: usize, buf: *const u8, len: i32) {
    unsafe {
        G_NET_LOGGED += 1;
        let mut line = [0u8; 240];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  ");
        put_str(&mut line, &mut p, what);
        put_str(&mut line, &mut p, " sock=");
        put_hex(&mut line, &mut p, s as u32);
        put_str(&mut line, &mut p, " len=");
        put_hex(&mut line, &mut p, len as u32);
        put_str(&mut line, &mut p, " data=");
        if !buf.is_null() && len > 0 && IsBadReadPtr(buf as *const c_void, 1) == FALSE {
            let show = len.min(48);
            for i in 0..show {
                if p >= line.len() - 3 {
                    break;
                }
                let c = *buf.add(i as usize);
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(c >> 4) as usize]);
                put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(c & 0xF) as usize]);
            }
        }
        emit(&line, p);
        net_ring_push(&line, p);
    }
}

extern "system" fn hook_send(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    unsafe {
        let r = G_REAL_SEND.unwrap()(s, buf, len, flags);
        if r > 0 {
            log_net_bytes("send", s, buf, r);
        }
        r
    }
}

extern "system" fn hook_recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    unsafe {
        let r = G_REAL_RECV.unwrap()(s, buf, len, flags);
        if r > 0 {
            log_net_bytes("recv", s, buf, r);
        }
        r
    }
}

extern "system" fn hook_send_to(
    s: usize,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const c_void,
    tolen: i32,
) -> i32 {
    unsafe {
        let r = G_REAL_SENDTO.unwrap()(s, buf, len, flags, to, tolen);
        if r > 0 {
            log_net_bytes("sendto", s, buf, r);
        }
        r
    }
}

extern "system" fn hook_recv_from(
    s: usize,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut c_void,
    fromlen: *mut i32,
) -> i32 {
    unsafe {
        let r = G_REAL_RECVFROM.unwrap()(s, buf, len, flags, from, fromlen);
        if r > 0 {
            log_net_bytes("recvfrom", s, buf, r);
        }
        r
    }
}

extern "system" fn hook_wsa_send_to(
    s: usize,
    bufs: *mut WsaBufRec,
    count: DWORD,
    sent: *mut DWORD,
    flags: DWORD,
    to: *const c_void,
    tolen: i32,
    ovl: *mut c_void,
    comp: *mut c_void,
) -> i32 {
    unsafe {
        let r = G_REAL_WSA_SENDTO.unwrap()(s, bufs, count, sent, flags, to, tolen, ovl, comp);
        let total = if !sent.is_null() && r == 0 { *sent } else { 0 };
        log_net_buf_array("WSASendTo", s, bufs, count, total);
        r
    }
}

extern "system" fn hook_wsa_recv_from(
    s: usize,
    bufs: *mut WsaBufRec,
    count: DWORD,
    recvd: *mut DWORD,
    flags: *mut DWORD,
    from: *mut c_void,
    fromlen: *mut i32,
    ovl: *mut c_void,
    comp: *mut c_void,
) -> i32 {
    unsafe {
        let r = G_REAL_WSA_RECVFROM.unwrap()(s, bufs, count, recvd, flags, from, fromlen, ovl, comp);
        if r == 0 && !recvd.is_null() && *recvd != 0 {
            log_net_buf_array("WSARecvFrom", s, bufs, count, *recvd);
        }
        r
    }
}

extern "system" fn hook_get_sock_opt(
    s: usize,
    level: i32,
    optname: i32,
    optval: *mut u8,
    optlen: *mut i32,
) -> i32 {
    unsafe {
        let r = G_REAL_GETSOCKOPT.unwrap()(s, level, optname, optval, optlen);
        if level == 1 && G_SOCKOPT_LOGGED < 60 {
            G_SOCKOPT_LOGGED += 1;
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  getsockopt sock=");
            put_hex(&mut line, &mut p, s as u32);
            put_str(&mut line, &mut p, " opt=");
            put_hex(&mut line, &mut p, optname as u32);
            put_str(&mut line, &mut p, " -> ");
            put_hex(&mut line, &mut p, r as u32);
            if r == 0
                && !optval.is_null()
                && !optlen.is_null()
                && *optlen >= 4
                && IsBadReadPtr(optval as *const c_void, 4) == FALSE
            {
                put_str(&mut line, &mut p, " val=");
                put_hex(&mut line, &mut p, *(optval as *const u32));
            }
            put_str(&mut line, &mut p, " caller=");
            put_hex(&mut line, &mut p, return_address());
            emit(&line, p);
        }
        r
    }
}

extern "system" fn hook_wsa_ioctl(
    s: usize,
    code: DWORD,
    inbuf: *mut c_void,
    inlen: DWORD,
    outbuf: *mut c_void,
    outlen: DWORD,
    done: *mut DWORD,
    ovl: *mut c_void,
    comp: *mut c_void,
) -> i32 {
    unsafe {
        let r = G_REAL_WSAIOCTL.unwrap()(s, code, inbuf, inlen, outbuf, outlen, done, ovl, comp);
        let caller = return_address();
        if crate::hooks::in_client_image(caller) && G_SOCKOPT_LOGGED < 80 {
            G_SOCKOPT_LOGGED += 1;
            let mut line = [0u8; 256];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WSAIoctl code=");
            put_hex(&mut line, &mut p, code);
            if code == 0xC800_0006
                && !inbuf.is_null()
                && inlen >= 16
                && IsBadReadPtr(inbuf, 16) == FALSE
            {
                put_str(&mut line, &mut p, " guid=");
                let g = inbuf as *const u8;
                for i in 0..16 {
                    let c = *g.add(i);
                    put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(c >> 4) as usize]);
                    put_byte(&mut line, &mut p, b"0123456789ABCDEF"[(c & 0xF) as usize]);
                }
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

extern "system" fn hook_ioctl_socket(s: usize, cmd: LONG, arg: *mut ULONG_PTR) -> i32 {
    unsafe {
        let r = G_REAL_IOCTLSOCKET_HOOK.unwrap()(s, cmd, arg);
        let caller = return_address();
        for i in 0..G_SYNC_SOCK_COUNT {
            if G_SYNC_SOCKS[i] == s
                && crate::hooks::in_client_image(caller)
                && G_SOCKOPT_LOGGED < 90
            {
                G_SOCKOPT_LOGGED += 1;
                let mut line = [0u8; 192];
                let mut q = 0usize;
                put_str(&mut line, &mut q, "AYODANCE_SHIM  ioctlsocket sock=");
                put_hex(&mut line, &mut q, s as u32);
                put_str(&mut line, &mut q, " cmd=");
                put_hex(&mut line, &mut q, cmd as u32);
                put_str(&mut line, &mut q, " arg=");
                put_hex(
                    &mut line,
                    &mut q,
                    if !arg.is_null() && IsBadReadPtr(arg as *const c_void, 4) == FALSE {
                        *arg as u32
                    } else {
                        0xFFFF_FFFF
                    },
                );
                put_str(&mut line, &mut q, " -> ");
                put_hex(&mut line, &mut q, r as u32);
                emit(&line, q);
                break;
            }
        }
        r
    }
}

// ------------------------------------------------- synchronous connect shim --
type PfnWsaConnect = Option<extern "system" fn(usize, *const c_void, i32) -> i32>;
type PfnIoctl = Option<extern "system" fn(usize, LONG, *mut ULONG_PTR) -> i32>;
type PfnWsaGetErr = Option<extern "system" fn() -> i32>;
type PfnWsaSetErr = Option<extern "system" fn(i32)>;
type PfnEnumEvents = Option<extern "system" fn(usize, usize, *mut c_void) -> i32>;
type PfnSelect = Option<extern "system" fn(i32, *mut c_void, *mut c_void, *mut c_void, *mut c_void) -> i32>;
type PfnWsaWait = Option<extern "system" fn(DWORD, *const usize, BOOL, DWORD, BOOL) -> DWORD>;
type PfnWsaCreateEvent = Option<extern "system" fn() -> usize>;
type PfnWaitSingle = Option<extern "system" fn(HANDLE, DWORD) -> DWORD>;
type PfnEventSelect = Option<extern "system" fn(usize, usize, LONG) -> i32>;
type PfnSetEvent = Option<extern "system" fn(HANDLE) -> BOOL>;

static mut G_REAL_CONNECT: PfnWsaConnect = None;
static mut G_SYNC_SOCKS: [usize; 16] = [0; 16];
static mut G_SYNC_SOCK_COUNT: usize = 0;
static mut G_FD_INJECTED: u32 = 0;
static mut G_IOCTL_SOCKET: PfnIoctl = None;
static mut G_WSA_GET_ERR: PfnWsaGetErr = None;
static mut G_WSA_SET_ERR: PfnWsaSetErr = None;
static mut G_REAL_ENUM: PfnEnumEvents = None;
static mut G_ENUM_LOGGED: u32 = 0;
static mut G_REAL_SELECT: PfnSelect = None;
static mut G_REAL_WSAWAIT: PfnWsaWait = None;
static mut G_WAIT_LOGGED: u32 = 0;
static mut G_REAL_CREATE_EVENT: PfnWsaCreateEvent = None;
static mut G_REAL_WAIT_SINGLE: PfnWaitSingle = None;
static mut G_WSA_EVENTS: [usize; 64] = [0; 64];
static mut G_WSA_EVENT_COUNT: usize = 0;
static mut G_WAIT_LIES: u32 = 0;
static mut G_REAL_EVENT_SELECT: PfnEventSelect = None;
static mut G_REAL_SET_EVENT: PfnSetEvent = None;
static mut G_SOCK_EVENTS: [[usize; 2]; 16] = [[0; 2]; 16];
static mut G_SOCK_EVENT_COUNT: usize = 0;

fn log_connect_dest(what: &str, name: *const c_void) {
    unsafe {
        let mut line = [0u8; 224];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  connect ");
        put_str(&mut line, &mut p, what);
        if !name.is_null() && IsBadReadPtr(name, 8) == FALSE {
            let b = name as *const u8;
            if *b == 2 && *b.add(1) == 0 {
                let port = ((*b.add(2) as u32) << 8) | *b.add(3) as u32;
                put_str(&mut line, &mut p, " -> ");
                put_hex(&mut line, &mut p, *b.add(4) as u32);
                put_byte(&mut line, &mut p, b'.');
                put_hex(&mut line, &mut p, *b.add(5) as u32);
                put_byte(&mut line, &mut p, b'.');
                put_hex(&mut line, &mut p, *b.add(6) as u32);
                put_byte(&mut line, &mut p, b'.');
                put_hex(&mut line, &mut p, *b.add(7) as u32);
                put_str(&mut line, &mut p, ":");
                put_hex(&mut line, &mut p, port);
            }
        }
        emit(&line, p);
    }
}

#[repr(C)]
struct ConnectJob {
    sock: usize,
    addr: [u8; 32],
    len: i32,
}

pub fn pulse_socket_event(sock: usize) {
    unsafe {
        for i in 0..G_SOCK_EVENT_COUNT {
            if G_SOCK_EVENTS[i][0] == sock {
                if let Some(f) = G_REAL_SET_EVENT {
                    f(G_SOCK_EVENTS[i][1] as HANDLE);
                }
                log_str("AYODANCE_SHIM  pulsed socket event\n");
                return;
            }
        }
    }
}

extern "system" fn connect_worker(lp: LPVOID) -> DWORD {
    unsafe {
        let job = &*(lp as *const ConnectJob);
        let mut nb: ULONG_PTR = 0;
        if let Some(f) = G_IOCTL_SOCKET {
            f(job.sock, 0x8004_667Eu32 as i32, &mut nb);
        }
        let r = G_REAL_CONNECT.unwrap()(job.sock, job.addr.as_ptr() as *const c_void, job.len);
        let mut err = 0i32;
        if r != 0 {
            if let Some(f) = G_WSA_GET_ERR {
                err = f();
            }
        }
        nb = 1;
        if let Some(f) = G_IOCTL_SOCKET {
            f(job.sock, 0x8004_667Eu32 as i32, &mut nb);
        }
        let mut line = [0u8; 160];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  async connect done sock=");
        put_hex(&mut line, &mut p, job.sock as u32);
        put_str(&mut line, &mut p, " result=");
        put_hex(&mut line, &mut p, r as u32);
        put_str(&mut line, &mut p, " wsaerr=");
        put_hex(&mut line, &mut p, err as u32);
        emit(&line, p);
        if r == 0 && G_SYNC_SOCK_COUNT < 16 {
            G_SYNC_SOCKS[G_SYNC_SOCK_COUNT] = job.sock;
            G_SYNC_SOCK_COUNT += 1;
        }
        if r == 0 {
            pulse_socket_event(job.sock);
        }
        0
    }
}

extern "system" fn hook_connect(s: usize, name: *const c_void, len: i32) -> i32 {
    unsafe {
        log_connect_dest("begin", name);
        let job = VirtualAlloc(
            core::ptr::null_mut(),
            core::mem::size_of::<ConnectJob>(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        ) as *mut ConnectJob;
        if job.is_null() {
            if let Some(f) = G_WSA_SET_ERR {
                f(10035);
            }
            return -1;
        }
        (*job).sock = s;
        (*job).len = len.min(32);
        if !name.is_null() {
            let src = name as *const u8;
            for i in 0..(*job).len as usize {
                (*job).addr[i] = *src.add(i);
            }
        }
        if CreateThread(
            core::ptr::null(),
            0,
            Some(connect_worker),
            job as LPVOID,
            0,
            core::ptr::null_mut(),
        )
        .is_null()
        {
            if let Some(f) = G_WSA_SET_ERR {
                f(10035);
            }
            return -1;
        }
        if let Some(f) = G_WSA_SET_ERR {
            f(10035);
        }
        -1
    }
}

extern "system" fn hook_enum_network_events(
    s: usize,
    hevent: usize,
    events: *mut c_void,
) -> i32 {
    unsafe {
        let r = G_REAL_ENUM.unwrap()(s, hevent, events);
        if r == 0
            && !events.is_null()
            && IsBadReadPtr(events, 44) == FALSE
        {
            let ev = events as *mut i32;
            if G_ENUM_LOGGED < 30 {
                G_ENUM_LOGGED += 1;
                let mut line = [0u8; 128];
                let mut q = 0usize;
                put_str(&mut line, &mut q, "AYODANCE_SHIM  EnumNetEvents sock=");
                put_hex(&mut line, &mut q, s as u32);
                put_str(&mut line, &mut q, " real=");
                put_hex(&mut line, &mut q, *ev as u32);
                emit(&line, q);
            }
            for i in 0..G_SYNC_SOCK_COUNT {
                if G_SYNC_SOCKS[i] == s {
                    *ev |= 0x10;
                    *ev.add(1 + 4) = 0;
                    *ev |= 0x02;
                    *ev.add(1 + 1) = 0;
                    if G_FD_INJECTED < 10 {
                        log_str("AYODANCE_SHIM  injected FD_CONNECT\n");
                    }
                    G_FD_INJECTED += 1;
                    break;
                }
            }
        }
        r
    }
}

fn fd_count(fds: *mut c_void) -> u32 {
    unsafe {
        if fds.is_null() || IsBadReadPtr(fds, 4) != FALSE {
            return 0xFFFF_FFFF;
        }
        *(fds as *const u32)
    }
}

extern "system" fn hook_select(
    nfds: i32,
    readfds: *mut c_void,
    writefds: *mut c_void,
    exceptfds: *mut c_void,
    timeout: *mut c_void,
) -> i32 {
    unsafe {
        let r = G_REAL_SELECT.unwrap()(nfds, readfds, writefds, exceptfds, timeout);
        if G_WAIT_LOGGED < 30 {
            G_WAIT_LOGGED += 1;
            let mut line = [0u8; 224];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  select nfds=");
            put_hex(&mut line, &mut p, nfds as u32);
            put_str(&mut line, &mut p, " r=");
            put_hex(&mut line, &mut p, fd_count(readfds));
            put_str(&mut line, &mut p, " w=");
            put_hex(&mut line, &mut p, fd_count(writefds));
            put_str(&mut line, &mut p, " x=");
            put_hex(&mut line, &mut p, fd_count(exceptfds));
            put_str(&mut line, &mut p, " -> ");
            put_hex(&mut line, &mut p, r as u32);
            emit(&line, p);
        }
        r
    }
}

extern "system" fn hook_wsa_wait(
    cevents: DWORD,
    events: *const usize,
    wait_all: BOOL,
    timeout: DWORD,
    overlapped: BOOL,
) -> DWORD {
    unsafe {
        let use_timeout = if timeout == 0xFFFF_FFFF { 100 } else { timeout };
        if G_WAIT_LOGGED < 40 {
            G_WAIT_LOGGED += 1;
            let mut line = [0u8; 192];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WsaWait events=");
            put_hex(&mut line, &mut p, cevents);
            put_str(&mut line, &mut p, " timeout=");
            put_hex(&mut line, &mut p, timeout);
            put_str(&mut line, &mut p, " use=");
            put_hex(&mut line, &mut p, use_timeout);
            emit(&line, p);
        }
        G_REAL_WSAWAIT.unwrap()(cevents, events, wait_all, use_timeout, overlapped)
    }
}

extern "system" fn hook_wsa_create_event() -> usize {
    unsafe {
        let r = G_REAL_CREATE_EVENT.unwrap()();
        if r != 0 && G_WSA_EVENT_COUNT < 64 {
            G_WSA_EVENTS[G_WSA_EVENT_COUNT] = r;
            G_WSA_EVENT_COUNT += 1;
            let mut line = [0u8; 128];
            let mut p = 0usize;
            put_str(&mut line, &mut p, "AYODANCE_SHIM  WSACreateEvent -> ");
            put_hex(&mut line, &mut p, r as u32);
            emit(&line, p);
        }
        r
    }
}

extern "system" fn hook_wait_for_single_object(h: HANDLE, timeout: DWORD) -> DWORD {
    unsafe {
        for i in 0..G_WSA_EVENT_COUNT {
            if G_WSA_EVENTS[i] == h as usize {
                if G_WAIT_LIES < 20 {
                    let mut line = [0u8; 128];
                    let mut p = 0usize;
                    put_str(&mut line, &mut p, "AYODANCE_SHIM  wait lied (signaled) handle=");
                    put_hex(&mut line, &mut p, h as u32);
                    emit(&line, p);
                }
                G_WAIT_LIES += 1;
                return WAIT_OBJECT_0;
            }
        }
        G_REAL_WAIT_SINGLE.unwrap()(h, timeout)
    }
}

extern "system" fn hook_wsa_event_select(s: usize, hevent: usize, mask: LONG) -> i32 {
    unsafe {
        let r = G_REAL_EVENT_SELECT.unwrap()(s, hevent, mask);
        let mut line = [0u8; 192];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  WSAEventSelect sock=");
        put_hex(&mut line, &mut p, s as u32);
        put_str(&mut line, &mut p, " ev=");
        put_hex(&mut line, &mut p, hevent as u32);
        put_str(&mut line, &mut p, " mask=");
        put_hex(&mut line, &mut p, mask as u32);
        emit(&line, p);
        if hevent != 0 && G_SOCK_EVENT_COUNT < 16 {
            G_SOCK_EVENTS[G_SOCK_EVENT_COUNT] = [s, hevent];
            G_SOCK_EVENT_COUNT += 1;
        }
        for i in 0..G_SYNC_SOCK_COUNT {
            if G_SYNC_SOCKS[i] == s {
                pulse_socket_event(s);
            }
        }
        r
    }
}

pub fn install_connect_shim() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        if !env_flag(b"AYODANCE_SYNCCONNECT\0") {
            return;
        }
        let mut w = GetModuleHandleA(b"WS2_32.dll\0".as_ptr());
        if w.is_null() {
            w = LoadLibraryA(b"WS2_32.dll\0".as_ptr());
        }
        if w.is_null() {
            log_str("AYODANCE_SHIM  ws2_32 unavailable for connect shim\n");
            return;
        }
        let gp = |n: &[u8]| GetProcAddress(w, n.as_ptr());
        let f = gp(b"ioctlsocket\0");
        if !f.is_null() {
            G_IOCTL_SOCKET = Some(core::mem::transmute(f));
        }
        let f = gp(b"WSAGetLastError\0");
        if !f.is_null() {
            G_WSA_GET_ERR = Some(core::mem::transmute(f));
        }
        let f = gp(b"WSASetLastError\0");
        if !f.is_null() {
            G_WSA_SET_ERR = Some(core::mem::transmute(f));
        }
        let t = gp(b"connect\0");
        log_bytes("prologue-connect", t as u32, 16);
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_CONNECT = Some(core::mem::transmute(tr));
        }
        let t = gp(b"select\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_SELECT = Some(core::mem::transmute(tr));
            patch_export(w, b"select\0", hook_select as *const () as usize as *const c_void);
        }
        let t = gp(b"WSAWaitForMultipleEvents\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_WSAWAIT = Some(core::mem::transmute(tr));
            patch_export(w, b"WSAWaitForMultipleEvents\0", hook_wsa_wait as *const () as usize as *const c_void);
        }
        let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        if !k32.is_null() {
            let f = GetProcAddress(k32, b"SetEvent\0".as_ptr());
            if !f.is_null() {
                G_REAL_SET_EVENT = Some(core::mem::transmute(f));
            }
        }
        let t = gp(b"WSAEventSelect\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_EVENT_SELECT = Some(core::mem::transmute(tr));
            patch_export(w, b"WSAEventSelect\0", hook_wsa_event_select as *const () as usize as *const c_void);
        }
        let t = gp(b"WSACreateEvent\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_CREATE_EVENT = Some(core::mem::transmute(tr));
            patch_export(w, b"WSACreateEvent\0", hook_wsa_create_event as *const () as usize as *const c_void);
        }
        if !k32.is_null() {
            let t = GetProcAddress(k32, b"WaitForSingleObject\0".as_ptr());
            log_bytes("prologue-WaitForSingleObject", t as u32, 16);
            let tr = make_trampoline_var(t);
            if !tr.is_null() {
                G_REAL_WAIT_SINGLE = Some(core::mem::transmute(tr));
                patch_export(k32, b"WaitForSingleObject\0", hook_wait_for_single_object as *const () as usize as *const c_void);
            }
        }
        let t = gp(b"WSAEnumNetworkEvents\0");
        log_bytes("prologue-WSAEnumNetworkEvents", t as u32, 16);
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_ENUM = Some(core::mem::transmute(tr));
            patch_export(w, b"WSAEnumNetworkEvents\0", hook_enum_network_events as *const () as usize as *const c_void);
        }
        if G_REAL_CONNECT.is_some() {
            patch_export(w, b"connect\0", hook_connect as *const () as usize as *const c_void);
            log_str("AYODANCE_SHIM  synchronous-connect shim installed\n");
        } else {
            log_str("AYODANCE_SHIM  connect trampoline failed, shim skipped\n");
        }
    }
}

pub fn install_net_log_shim() {
    static mut DONE: bool = false;
    unsafe {
        if DONE {
            return;
        }
        DONE = true;
        if !env_flag(b"AYODANCE_NETLOG\0") {
            return;
        }
        let w = GetModuleHandleA(b"WS2_32.dll\0".as_ptr());
        if w.is_null() {
            return;
        }
        let gp = |n: &[u8]| GetProcAddress(w, n.as_ptr());
        let t = gp(b"send\0");
        log_bytes("prologue-send", t as u32, 16);
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_SEND = Some(core::mem::transmute(tr));
            patch_export(w, b"send\0", hook_send as *const () as usize as *const c_void);
        }
        let t = gp(b"recv\0");
        log_bytes("prologue-recv", t as u32, 16);
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_RECV = Some(core::mem::transmute(tr));
            patch_export(w, b"recv\0", hook_recv as *const () as usize as *const c_void);
        }
        let t = gp(b"WSASend\0");
        log_bytes("prologue-WSASend", t as u32, 16);
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_WSA_SEND = Some(core::mem::transmute(tr));
            patch_export(w, b"WSASend\0", hook_wsa_send as *const () as usize as *const c_void);
        }
        let t = gp(b"WSARecv\0");
        log_bytes("prologue-WSARecv", t as u32, 16);
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_WSA_RECV = Some(core::mem::transmute(tr));
            patch_export(w, b"WSARecv\0", hook_wsa_recv as *const () as usize as *const c_void);
        }
        let t = gp(b"sendto\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_SENDTO = Some(core::mem::transmute(tr));
            patch_export(w, b"sendto\0", hook_send_to as *const () as usize as *const c_void);
        }
        let t = gp(b"recvfrom\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_RECVFROM = Some(core::mem::transmute(tr));
            patch_export(w, b"recvfrom\0", hook_recv_from as *const () as usize as *const c_void);
        }
        let t = gp(b"WSASendTo\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_WSA_SENDTO = Some(core::mem::transmute(tr));
            patch_export(w, b"WSASendTo\0", hook_wsa_send_to as *const () as usize as *const c_void);
        }
        let t = gp(b"WSARecvFrom\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_WSA_RECVFROM = Some(core::mem::transmute(tr));
            patch_export(w, b"WSARecvFrom\0", hook_wsa_recv_from as *const () as usize as *const c_void);
        }
        let t = gp(b"ioctlsocket\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_IOCTLSOCKET_HOOK = Some(core::mem::transmute(tr));
            patch_export(w, b"ioctlsocket\0", hook_ioctl_socket as *const () as usize as *const c_void);
        }
        let t = gp(b"getsockopt\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_GETSOCKOPT = Some(core::mem::transmute(tr));
            patch_export(w, b"getsockopt\0", hook_get_sock_opt as *const () as usize as *const c_void);
        }
        let t = gp(b"WSAIoctl\0");
        let tr = make_trampoline_var(t);
        if !tr.is_null() {
            G_REAL_WSAIOCTL = Some(core::mem::transmute(tr));
            patch_export(w, b"WSAIoctl\0", hook_wsa_ioctl as *const () as usize as *const c_void);
        }
        let mut line = [0u8; 192];
        let mut p = 0usize;
        put_str(&mut line, &mut p, "AYODANCE_SHIM  sockethooks GSO=");
        put_hex(&mut line, &mut p, G_REAL_GETSOCKOPT.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " IOC=");
        put_hex(&mut line, &mut p, G_REAL_IOCTLSOCKET_HOOK.map(|f| f as usize as u32).unwrap_or(0));
        put_str(&mut line, &mut p, " WSAIOC=");
        put_hex(&mut line, &mut p, G_REAL_WSAIOCTL.map(|f| f as usize as u32).unwrap_or(0));
        emit(&line, p);
        if G_REAL_SEND.is_some() && G_REAL_RECV.is_some() && G_REAL_WSA_SEND.is_some() && G_REAL_WSA_RECV.is_some() {
            log_str("AYODANCE_SHIM  netlog hooks installed\n");
        } else {
            log_str("AYODANCE_SHIM  netlog trampoline failed\n");
        }
    }
}
