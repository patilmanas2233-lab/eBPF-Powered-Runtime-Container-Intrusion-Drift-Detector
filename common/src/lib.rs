#![no_std]

pub const MAX_COMM_LEN: usize = 16;
pub const MAX_FILENAME_LEN: usize = 256;

pub const EVENT_KIND_PROCESS_EXEC: u32 = 1;
pub const EVENT_KIND_NET_CONNECT: u32 = 2;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

/// Telemetry event emitted when a monitored container executes a process
/// (`sched:sched_process_exec`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessExecEvent {
    pub event_type: u32,
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub cgroup_id: u64,
    pub comm: [u8; MAX_COMM_LEN],
    pub filename: [u8; MAX_FILENAME_LEN],
}

/// Telemetry event emitted when a monitored container initiates an outbound
/// socket connection (`syscalls:sys_enter_connect`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NetConnectEvent {
    pub event_type: u32,
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub cgroup_id: u64,
    pub family: u16,
    pub port: u16,
    pub addr_v4: [u8; 4],
    pub addr_v6: [u8; 16],
    pub comm: [u8; MAX_COMM_LEN],
}

#[cfg(all(feature = "user", target_os = "linux"))]
unsafe impl aya::Pod for ProcessExecEvent {}

#[cfg(all(feature = "user", target_os = "linux"))]
unsafe impl aya::Pod for NetConnectEvent {}
