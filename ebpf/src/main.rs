#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_probe_read_kernel_str_bytes, bpf_probe_read_user,
    },
    macros::{map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::TracePointContext,
    EbpfContext,
};
use common::{
    NetConnectEvent, ProcessExecEvent, AF_INET, AF_INET6, EVENT_KIND_NET_CONNECT,
    EVENT_KIND_PROCESS_EXEC,
};

#[map]
static MONITORED_CGROUPS: HashMap<u64, u8> = HashMap::with_max_entries(4096, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[inline(always)]
fn monitored_cgroup_id() -> Option<u64> {
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    if unsafe { MONITORED_CGROUPS.get(&cgroup_id) }.is_some() {
        Some(cgroup_id)
    } else {
        None
    }
}

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    match try_sched_process_exec(&ctx) {
        Ok(ret) => ret,
        Err(_) => 0,
    }
}

fn try_sched_process_exec(ctx: &TracePointContext) -> Result<u32, i64> {
    let Some(cgroup_id) = monitored_cgroup_id() else {
        return Ok(0);
    };

    // Tracepoint format for `sched:sched_process_exec`:
    //   offset 8: __data_loc char[] filename (lower 16 bits = relative offset from ctx)
    const FILENAME_DATA_LOC_OFFSET: usize = 8;
    let data_loc: u32 = unsafe { ctx.read_at(FILENAME_DATA_LOC_OFFSET)? };
    let filename_offset = (data_loc & 0xFFFF) as usize;
    let filename_ptr = unsafe { (ctx.as_ptr() as *const u8).add(filename_offset) };

    let Some(mut entry) = EVENTS.reserve::<ProcessExecEvent>(0) else {
        return Ok(0);
    };

    let ptr = entry.as_mut_ptr();
    unsafe {
        core::ptr::write_bytes(ptr, 0, 1);

        let pid_tgid = bpf_get_current_pid_tgid();
        (*ptr).event_type = EVENT_KIND_PROCESS_EXEC;
        (*ptr).pid = (pid_tgid & 0xFFFF_FFFF) as u32;
        (*ptr).tgid = (pid_tgid >> 32) as u32;
        (*ptr).uid = (bpf_get_current_uid_gid() & 0xFFFF_FFFF) as u32;
        (*ptr).cgroup_id = cgroup_id;

        if let Ok(comm) = ctx.command() {
            (*ptr).comm = comm;
        }

        let _ = bpf_probe_read_kernel_str_bytes(filename_ptr, &mut (*ptr).filename);
    }

    entry.submit(0);
    Ok(0)
}

#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    match try_sys_enter_connect(&ctx) {
        Ok(ret) => ret,
        Err(_) => 0,
    }
}

fn try_sys_enter_connect(ctx: &TracePointContext) -> Result<u32, i64> {
    let Some(cgroup_id) = monitored_cgroup_id() else {
        return Ok(0);
    };

    // Tracepoint format for `syscalls:sys_enter_connect`:
    //   offset 16: int fd (8 bytes)
    //   offset 24: const struct sockaddr *uservaddr (8 bytes)
    //   offset 32: int addrlen (8 bytes)
    const USERVADDR_OFFSET: usize = 24;
    let sockaddr_addr: u64 = unsafe { ctx.read_at(USERVADDR_OFFSET)? };
    if sockaddr_addr == 0 {
        return Ok(0);
    }

    let sa_family: u16 = unsafe { bpf_probe_read_user(sockaddr_addr as *const u16)? };
    if sa_family != AF_INET && sa_family != AF_INET6 {
        return Ok(0);
    }

    let Some(mut entry) = EVENTS.reserve::<NetConnectEvent>(0) else {
        return Ok(0);
    };

    let ptr = entry.as_mut_ptr();
    unsafe {
        core::ptr::write_bytes(ptr, 0, 1);

        let pid_tgid = bpf_get_current_pid_tgid();
        (*ptr).event_type = EVENT_KIND_NET_CONNECT;
        (*ptr).pid = (pid_tgid & 0xFFFF_FFFF) as u32;
        (*ptr).tgid = (pid_tgid >> 32) as u32;
        (*ptr).uid = (bpf_get_current_uid_gid() & 0xFFFF_FFFF) as u32;
        (*ptr).cgroup_id = cgroup_id;
        (*ptr).family = sa_family;

        if let Ok(comm) = ctx.command() {
            (*ptr).comm = comm;
        }

        if sa_family == AF_INET {
            let sa = match bpf_probe_read_user(sockaddr_addr as *const SockAddrIn) {
                Ok(val) => val,
                Err(_) => {
                    entry.discard(0);
                    return Ok(0);
                }
            };
            (*ptr).port = u16::from_be(sa.sin_port);
            (*ptr).addr_v4 = sa.sin_addr;
        } else {
            let sa6 = match bpf_probe_read_user(sockaddr_addr as *const SockAddrIn6) {
                Ok(val) => val,
                Err(_) => {
                    entry.discard(0);
                    return Ok(0);
                }
            };
            (*ptr).port = u16::from_be(sa6.sin6_port);
            (*ptr).addr_v6 = sa6.sin6_addr;
        }
    }

    entry.submit(0);
    Ok(0)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
