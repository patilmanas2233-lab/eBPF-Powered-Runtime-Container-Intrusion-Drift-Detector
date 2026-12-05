use anyhow::Result;
use common::{
    NetConnectEvent, ProcessExecEvent, AF_INET, AF_INET6, EVENT_KIND_NET_CONNECT,
    EVENT_KIND_PROCESS_EXEC, MAX_COMM_LEN, MAX_FILENAME_LEN,
};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::{broadcast, RwLock};
use tracing::{debug, info, warn};

use crate::baseline::BaselineProfile;
use crate::docker::{discover_docker_containers, ContainerInfo};
use crate::{handle_ring_event, Mode};

#[derive(Hash, PartialEq, Eq, Clone)]
struct SeenProc {
    container_id: String,
    pid: u32,
    comm: String,
    executable: String,
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct SeenConn {
    container_id: String,
    family: u16,
    addr: [u8; 16],
    port: u16,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedProc {
    pid: u32,
    uid: u32,
    comm: String,
    executable: String,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedConn {
    family: u16,
    addr_v4: [u8; 4],
    addr_v6: [u8; 16],
    port: u16,
}

/// Cross-platform Docker polling backend for macOS, Windows, and non-privileged Linux.
///
/// Discovers running containers via `docker ps`, polls process tables with `docker top`,
/// and inspects active outbound TCP sockets via `/proc/net/tcp{,6}` inside each container,
/// feeding synthetic `ProcessExecEvent` and `NetConnectEvent` payloads into the shared
/// baseline and WebSocket alert pipeline.
pub async fn run_docker_poller(
    mode: Mode,
    baseline_path: &Path,
    baseline: Arc<RwLock<BaselineProfile>>,
    containers: Arc<RwLock<HashMap<u64, ContainerInfo>>>,
    container_filter: Option<String>,
    poll_interval: Duration,
    alert_tx: broadcast::Sender<String>,
) -> Result<()> {
    let mut seen_procs: HashSet<SeenProc> = HashSet::new();
    let mut seen_conns: HashSet<SeenConn> = HashSet::new();
    let mut active_containers: HashSet<String> = HashSet::new();
    let mut ticker = tokio::time::interval(poll_interval);

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl+C, shutting down");
                if mode == Mode::Learn {
                    let guard = baseline.read().await;
                    guard.save(baseline_path)?;
                    info!(baseline = %baseline_path.display(), "saved learned baseline");
                }
                break;
            }
            _ = ticker.tick() => {
                let discovered = match discover_docker_containers(container_filter.as_deref()) {
                    Ok(list) => list,
                    Err(err) => {
                        warn!(error = %err, "docker CLI polling failed (is Docker running?)");
                        continue;
                    }
                };

                let current_ids: HashSet<String> =
                    discovered.iter().map(|c| c.container_id.clone()).collect();

                for info in &discovered {
                    if active_containers.insert(info.container_id.clone()) {
                        info!(
                            cgroup_id = info.cgroup_id,
                            container = %info.name,
                            image = %info.image,
                            "monitoring container via Docker polling backend"
                        );
                    }
                }
                active_containers.retain(|id| current_ids.contains(id));
                seen_procs.retain(|p| current_ids.contains(&p.container_id));
                seen_conns.retain(|c| current_ids.contains(&c.container_id));

                {
                    let mut map_guard = containers.write().await;
                    map_guard.clear();
                    for info in &discovered {
                        map_guard.insert(info.cgroup_id, info.clone());
                    }
                }

                for info in &discovered {
                    if let Ok(procs) = fetch_container_procs(&info.container_id).await {
                        for p in procs {
                            let key = SeenProc {
                                container_id: info.container_id.clone(),
                                pid: p.pid,
                                comm: p.comm.clone(),
                                executable: p.executable.clone(),
                            };
                            if seen_procs.insert(key) {
                                let ev = build_process_event(info.cgroup_id, &p);
                                handle_ring_event(
                                    as_bytes(&ev),
                                    mode,
                                    baseline_path,
                                    &baseline,
                                    &containers,
                                    &alert_tx,
                                )
                                .await?;
                            }
                        }
                    }

                    if let Ok(conns) = fetch_container_conns(&info.container_id).await {
                        for c in conns {
                            let mut addr_key = [0u8; 16];
                            if c.family == AF_INET {
                                addr_key[..4].copy_from_slice(&c.addr_v4);
                            } else {
                                addr_key.copy_from_slice(&c.addr_v6);
                            }
                            let key = SeenConn {
                                container_id: info.container_id.clone(),
                                family: c.family,
                                addr: addr_key,
                                port: c.port,
                            };
                            if seen_conns.insert(key) {
                                let ev = build_net_event(info.cgroup_id, &c);
                                handle_ring_event(
                                    as_bytes(&ev),
                                    mode,
                                    baseline_path,
                                    &baseline,
                                    &containers,
                                    &alert_tx,
                                )
                                .await?;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

async fn fetch_container_procs(container_id: &str) -> Result<Vec<ParsedProc>> {
    let output = Command::new("docker")
        .args(["top", container_id, "-eo", "pid,uid,comm,args"])
        .output()
        .await?;

    if !output.status.success() {
        debug!(
            container_id,
            stderr = %String::from_utf8_lossy(&output.stderr).trim(),
            "docker top failed"
        );
        return Ok(Vec::new());
    }

    Ok(parse_docker_top(&String::from_utf8_lossy(&output.stdout)))
}

async fn fetch_container_conns(container_id: &str) -> Result<Vec<ParsedConn>> {
    let mut conns = Vec::new();
    for (path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let output = Command::new("docker")
            .args(["exec", container_id, "cat", path])
            .output()
            .await?;

        if output.status.success() {
            conns.extend(parse_proc_net_tcp(
                &String::from_utf8_lossy(&output.stdout),
                is_v6,
            ));
        }
    }
    Ok(conns)
}

fn parse_docker_top(stdout: &str) -> Vec<ParsedProc> {
    let mut procs = Vec::new();
    for (idx, line) in stdout.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Skip header row (e.g. `PID UID COMMAND COMMAND`)
        if idx == 0 && trimmed.starts_with("PID") {
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        let Some(pid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let uid = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let comm = parts.next().unwrap_or_default().to_string();
        let arg0 = parts.next().unwrap_or(comm.as_str()).to_string();

        procs.push(ParsedProc {
            pid,
            uid,
            comm,
            executable: arg0,
        });
    }
    procs
}

fn parse_proc_net_tcp(contents: &str, is_v6: bool) -> Vec<ParsedConn> {
    let mut conns = Vec::new();
    for (idx, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (idx == 0 && trimmed.starts_with("sl")) {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // Socket state: 01 = TCP_ESTABLISHED, 02 = TCP_SYN_SENT
        let state = cols[3];
        if state != "01" && state != "02" {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[2].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }

        if !is_v6 {
            if let Some(octets) = decode_proc_ipv4(ip_hex) {
                if !Ipv4Addr::from(octets).is_unspecified() {
                    conns.push(ParsedConn {
                        family: AF_INET,
                        addr_v4: octets,
                        addr_v6: [0; 16],
                        port,
                    });
                }
            }
        } else if let Some(octets) = decode_proc_ipv6(ip_hex) {
            if !Ipv6Addr::from(octets).is_unspecified() {
                conns.push(ParsedConn {
                    family: AF_INET6,
                    addr_v4: [0; 4],
                    addr_v6: octets,
                    port,
                });
            }
        }
    }
    conns
}

fn decode_proc_ipv4(hex: &str) -> Option<[u8; 4]> {
    if hex.len() != 8 {
        return None;
    }
    let raw = u32::from_str_radix(hex, 16).ok()?;
    // /proc/net/tcp stores IPv4 in host-endian (little-endian on x86_64/arm64) 32-bit word.
    Some(raw.to_le_bytes())
}

fn decode_proc_ipv6(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    Some(out)
}

fn build_process_event(cgroup_id: u64, proc_info: &ParsedProc) -> ProcessExecEvent {
    let mut comm = [0u8; MAX_COMM_LEN];
    copy_trunc(&proc_info.comm, &mut comm);

    let mut filename = [0u8; MAX_FILENAME_LEN];
    copy_trunc(&proc_info.executable, &mut filename);

    ProcessExecEvent {
        event_type: EVENT_KIND_PROCESS_EXEC,
        pid: proc_info.pid,
        tgid: proc_info.pid,
        uid: proc_info.uid,
        cgroup_id,
        comm,
        filename,
    }
}

fn build_net_event(cgroup_id: u64, conn: &ParsedConn) -> NetConnectEvent {
    let mut comm = [0u8; MAX_COMM_LEN];
    copy_trunc("tcp-socket", &mut comm);

    NetConnectEvent {
        event_type: EVENT_KIND_NET_CONNECT,
        pid: 0,
        tgid: 0,
        uid: 0,
        cgroup_id,
        family: conn.family,
        port: conn.port,
        addr_v4: conn.addr_v4,
        addr_v6: conn.addr_v6,
        comm,
    }
}

fn copy_trunc(src: &str, dst: &mut [u8]) {
    let bytes = src.as_bytes();
    let len = bytes.len().min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&bytes[..len]);
}

fn as_bytes<T: Copy>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts(val as *const T as *const u8, std::mem::size_of::<T>()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_top_output() {
        let sample = "\
PID   UID   COMMAND   COMMAND
1234  0     sleep     sleep 3600
5678  1000  nc        /bin/nc 1.1.1.1 80
";
        let procs = parse_docker_top(sample);
        assert_eq!(procs.len(), 2);
        assert_eq!(
            procs[0],
            ParsedProc {
                pid: 1234,
                uid: 0,
                comm: "sleep".to_string(),
                executable: "sleep".to_string(),
            }
        );
        assert_eq!(
            procs[1],
            ParsedProc {
                pid: 5678,
                uid: 1000,
                comm: "nc".to_string(),
                executable: "/bin/nc".to_string(),
            }
        );
    }

    #[test]
    fn parses_proc_net_tcp_v4_and_v6() {
        // 01010101:0050 -> 1.1.1.1:80, state 01 (ESTABLISHED)
        // 00000000:0050 -> 0.0.0.0:80, state 0A (LISTEN -> skipped)
        let v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 020011AC:A234 01010101:0050 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 0 0 0 10 -1
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1 00000000 0 0 0 10 -1
";
        let parsed_v4 = parse_proc_net_tcp(v4, false);
        assert_eq!(parsed_v4.len(), 1);
        assert_eq!(parsed_v4[0].addr_v4, [1, 1, 1, 1]);
        assert_eq!(parsed_v4[0].port, 80);

        // ::1 in 4 little-endian 32-bit words: 00000000 00000000 00000000 01000000
        let v6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:C350 00000000000000000000000001000000:01BB 02 00000000:00000000 00:00000000 00000000     0        0 22345 1 00000000 0 0 0 10 -1
";
        let parsed_v6 = parse_proc_net_tcp(v6, true);
        assert_eq!(parsed_v6.len(), 1);
        assert_eq!(parsed_v6[0].port, 443);
        assert_eq!(parsed_v6[0].addr_v6, Ipv6Addr::LOCALHOST.octets());
    }
}
