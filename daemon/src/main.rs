mod baseline;
mod docker;
mod poller;
mod ws;

use anyhow::Result;
use clap::{Parser, ValueEnum};
use common::{
    NetConnectEvent, ProcessExecEvent, AF_INET, AF_INET6, EVENT_KIND_NET_CONNECT,
    EVENT_KIND_PROCESS_EXEC,
};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, RwLock};
use tracing::{error, info, warn};

use crate::baseline::BaselineProfile;
use crate::docker::ContainerInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Mode {
    Learn,
    Enforce,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Backend {
    /// Automatically choose `ebpf` on Linux and `docker-poll` on macOS/Windows.
    Auto,
    /// Linux kernel eBPF tracepoints via Aya (`sched_process_exec`, `sys_enter_connect`).
    Ebpf,
    /// Cross-platform Docker CLI polling (`docker top` + `/proc/net/tcp{,6}`).
    DockerPoll,
}

#[derive(Parser, Debug)]
#[command(
    name = "daemon",
    about = "eBPF & Cross-Platform Runtime Container Intrusion & Drift Detector"
)]
struct Args {
    /// Operating mode: `learn` builds baseline.json, `enforce` emits drift alerts.
    #[arg(long, value_enum, default_value_t = Mode::Enforce)]
    mode: Mode,

    /// Telemetry backend (`auto`, `ebpf`, or `docker-poll`).
    #[arg(long, value_enum, default_value_t = Backend::Auto)]
    backend: Backend,

    /// Path to the JSON baseline profile.
    #[arg(long, default_value = "baseline.json")]
    baseline: PathBuf,

    /// Path to the compiled eBPF ELF object (Linux `ebpf` backend; ignored with `embed-ebpf`).
    #[arg(long, default_value = "target/bpfel-unknown-none/release/detector-ebpf")]
    ebpf_path: PathBuf,

    /// Socket address for the WebSocket alert stream (`ws://<addr>/alerts`).
    #[arg(long, default_value = "127.0.0.1:9090")]
    ws_addr: SocketAddr,

    /// Optional container ID prefix or name filter.
    #[arg(long)]
    container: Option<String>,

    /// Interval in milliseconds for container discovery (and polling in `docker-poll` backend).
    #[arg(long, default_value_t = 2000)]
    poll_interval_ms: u64,
}

#[derive(Serialize)]
struct DriftAlert {
    timestamp_ms: u128,
    severity: &'static str,
    alert_type: &'static str,
    cgroup_id: u64,
    container: Option<ContainerInfo>,
    pid: u32,
    tid: u32,
    uid: u32,
    comm: String,
    details: serde_json::Value,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let effective_backend = match args.backend {
        Backend::Auto => {
            if cfg!(target_os = "linux") {
                Backend::Ebpf
            } else {
                Backend::DockerPoll
            }
        }
        other => other,
    };

    match effective_backend {
        Backend::Ebpf => run_ebpf_backend(args).await,
        Backend::DockerPoll => run_docker_poll_backend(args).await,
        Backend::Auto => unreachable!(),
    }
}

async fn run_docker_poll_backend(args: Args) -> Result<()> {
    let (baseline, containers, alert_tx) = init_shared_state(&args)?;

    info!(
        mode = ?args.mode,
        backend = "docker-poll",
        baseline = %args.baseline.display(),
        poll_interval_ms = args.poll_interval_ms,
        "detector running via cross-platform Docker polling; press Ctrl+C to stop"
    );

    poller::run_docker_poller(
        args.mode,
        &args.baseline,
        baseline,
        containers,
        args.container,
        Duration::from_millis(args.poll_interval_ms),
        alert_tx,
    )
    .await
}

fn init_shared_state(
    args: &Args,
) -> Result<(
    Arc<RwLock<BaselineProfile>>,
    Arc<RwLock<HashMap<u64, ContainerInfo>>>,
    broadcast::Sender<String>,
)> {
    let profile = match args.mode {
        Mode::Learn => BaselineProfile::load_or_default(&args.baseline)?,
        Mode::Enforce => BaselineProfile::load_required(&args.baseline)?,
    };
    let baseline = Arc::new(RwLock::new(profile));
    let containers = Arc::new(RwLock::new(HashMap::<u64, ContainerInfo>::new()));

    let (alert_tx, _) = broadcast::channel::<String>(256);
    let ws_tx = alert_tx.clone();
    let ws_addr = args.ws_addr;
    tokio::spawn(async move {
        if let Err(err) = ws::serve_alerts(ws_addr, ws_tx).await {
            error!(error = %err, "WebSocket server exited with error");
        }
    });

    Ok((baseline, containers, alert_tx))
}

#[cfg(target_os = "linux")]
async fn run_ebpf_backend(args: Args) -> Result<()> {
    use anyhow::Context;
    use aya::maps::{HashMap as BpfHashMap, MapData, RingBuf};
    use aya::programs::TracePoint;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::Mutex;

    let mut ebpf = load_ebpf(&args.ebpf_path)?;

    let exec_prog: &mut TracePoint = ebpf
        .program_mut("sched_process_exec")
        .context("eBPF program `sched_process_exec` not found")?
        .try_into()?;
    exec_prog.load()?;
    exec_prog.attach("sched", "sched_process_exec")?;

    let connect_prog: &mut TracePoint = ebpf
        .program_mut("sys_enter_connect")
        .context("eBPF program `sys_enter_connect` not found")?
        .try_into()?;
    connect_prog.load()?;
    connect_prog.attach("syscalls", "sys_enter_connect")?;

    info!("attached eBPF tracepoints: sched:sched_process_exec, syscalls:sys_enter_connect");

    let cgroup_map = BpfHashMap::<MapData, u64, u8>::try_from(
        ebpf.take_map("MONITORED_CGROUPS")
            .context("MONITORED_CGROUPS map not found")?,
    )?;
    let cgroup_map = Arc::new(Mutex::new(cgroup_map));

    let ring_buf = RingBuf::try_from(
        ebpf.take_map("EVENTS")
            .context("EVENTS ring buffer map not found")?,
    )?;
    let mut async_ring_buf = AsyncFd::new(ring_buf)?;

    let (baseline, containers, alert_tx) = init_shared_state(&args)?;

    sync_containers(&cgroup_map, &containers, args.container.as_deref()).await?;

    let poll_interval = Duration::from_millis(args.poll_interval_ms);
    let sync_map = Arc::clone(&cgroup_map);
    let sync_meta = Arc::clone(&containers);
    let container_filter = args.container.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval);
        loop {
            ticker.tick().await;
            if let Err(err) =
                sync_containers(&sync_map, &sync_meta, container_filter.as_deref()).await
            {
                warn!(error = %err, "failed to refresh Docker container cgroups");
            }
        }
    });

    info!(
        mode = ?args.mode,
        backend = "ebpf",
        baseline = %args.baseline.display(),
        "detector running; press Ctrl+C to stop"
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl+C, shutting down");
                if args.mode == Mode::Learn {
                    let guard = baseline.read().await;
                    guard.save(&args.baseline)?;
                    info!(baseline = %args.baseline.display(), "saved learned baseline");
                }
                break;
            }
            readable = async_ring_buf.readable_mut() => {
                let mut guard = readable?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    if let Err(err) = handle_ring_event(
                        item.as_ref(),
                        args.mode,
                        &args.baseline,
                        &baseline,
                        &containers,
                        &alert_tx,
                    )
                    .await
                    {
                        warn!(error = %err, "failed to process telemetry event");
                    }
                }
                guard.clear_ready();
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn load_ebpf(ebpf_path: &Path) -> Result<aya::Ebpf> {
    use anyhow::Context;

    #[cfg(feature = "embed-ebpf")]
    {
        let _ = ebpf_path;
        let bytes = aya::include_bytes_aligned!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../target/bpfel-unknown-none/release/detector-ebpf"
        ));
        aya::Ebpf::load(bytes).context("failed to load embedded eBPF object")
    }
    #[cfg(not(feature = "embed-ebpf"))]
    {
        aya::Ebpf::load_file(ebpf_path).with_context(|| {
            format!(
                "failed to load eBPF ELF from {} (build it first with `cargo xtask build-ebpf`)",
                ebpf_path.display()
            )
        })
    }
}

#[cfg(target_os = "linux")]
async fn sync_containers(
    cgroup_map: &Arc<tokio::sync::Mutex<aya::maps::HashMap<aya::maps::MapData, u64, u8>>>,
    containers: &Arc<RwLock<HashMap<u64, ContainerInfo>>>,
    filter: Option<&str>,
) -> Result<()> {
    use std::collections::HashSet;

    let discovered = docker::discover_containers(filter)?;
    let desired_ids: HashSet<u64> = discovered.keys().copied().collect();

    {
        let mut map = cgroup_map.lock().await;
        let existing_ids: Vec<u64> = map.keys().filter_map(|k| k.ok()).collect();

        for old_id in existing_ids {
            if !desired_ids.contains(&old_id) {
                let _ = map.remove(&old_id);
                info!(
                    cgroup_id = old_id,
                    "removed stopped container from MONITORED_CGROUPS"
                );
            }
        }

        for (&cgroup_id, info) in &discovered {
            if map.get(&cgroup_id, 0).is_err() {
                map.insert(cgroup_id, 1u8, 0)?;
                info!(
                    cgroup_id,
                    container = %info.name,
                    image = %info.image,
                    path = %info.cgroup_path,
                    "monitoring container cgroup"
                );
            }
        }
    }

    let mut meta_guard = containers.write().await;
    *meta_guard = discovered;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
async fn run_ebpf_backend(args: Args) -> Result<()> {
    anyhow::bail!(
        "the `ebpf` kernel backend requires Linux (kernel >= 5.8). On macOS/Windows, omit `--backend ebpf` (uses `docker-poll` automatically) or run the Linux collector container via `cargo xtask run-docker` (requested ELF: {})",
        args.ebpf_path.display()
    )
}

pub async fn handle_ring_event(
    bytes: &[u8],
    mode: Mode,
    baseline_path: &Path,
    baseline: &Arc<RwLock<BaselineProfile>>,
    containers: &Arc<RwLock<HashMap<u64, ContainerInfo>>>,
    alert_tx: &broadcast::Sender<String>,
) -> Result<()> {
    if bytes.len() < 4 {
        return Ok(());
    }
    let event_type = u32::from_ne_bytes(bytes[0..4].try_into()?);

    match event_type {
        EVENT_KIND_PROCESS_EXEC => {
            if bytes.len() < std::mem::size_of::<ProcessExecEvent>() {
                return Ok(());
            }
            let event =
                unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const ProcessExecEvent) };
            let comm = cstr_from_bytes(&event.comm);
            let filename = cstr_from_bytes(&event.filename);
            let container = containers.read().await.get(&event.cgroup_id).cloned();

            match mode {
                Mode::Learn => {
                    let changed = baseline.write().await.learn_process(&filename, &comm);
                    if changed {
                        baseline.read().await.save(baseline_path)?;
                        info!(
                            cgroup_id = event.cgroup_id,
                            comm = %comm,
                            filename = %filename,
                            "learned process execution"
                        );
                    }
                }
                Mode::Enforce => {
                    if !baseline.read().await.is_process_allowed(&filename, &comm) {
                        let alert = DriftAlert {
                            timestamp_ms: now_ms(),
                            severity: "high",
                            alert_type: "unexpected_process_exec",
                            cgroup_id: event.cgroup_id,
                            container,
                            pid: event.tgid,
                            tid: event.pid,
                            uid: event.uid,
                            comm,
                            details: serde_json::json!({
                                "filename": filename,
                            }),
                        };
                        emit_alert(&alert, alert_tx)?;
                    }
                }
            }
        }
        EVENT_KIND_NET_CONNECT => {
            if bytes.len() < std::mem::size_of::<NetConnectEvent>() {
                return Ok(());
            }
            let event =
                unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const NetConnectEvent) };
            let comm = cstr_from_bytes(&event.comm);
            let ip_str = format_ip(&event);
            let destination = format!("{ip_str}:{}", event.port);
            let container = containers.read().await.get(&event.cgroup_id).cloned();

            match mode {
                Mode::Learn => {
                    let changed = baseline.write().await.learn_destination(&destination);
                    if changed {
                        baseline.read().await.save(baseline_path)?;
                        info!(
                            cgroup_id = event.cgroup_id,
                            comm = %comm,
                            destination = %destination,
                            "learned outbound network connection"
                        );
                    }
                }
                Mode::Enforce => {
                    if !baseline
                        .read()
                        .await
                        .is_destination_allowed(&ip_str, event.port)
                    {
                        let alert = DriftAlert {
                            timestamp_ms: now_ms(),
                            severity: "critical",
                            alert_type: "unauthorized_net_connect",
                            cgroup_id: event.cgroup_id,
                            container,
                            pid: event.tgid,
                            tid: event.pid,
                            uid: event.uid,
                            comm,
                            details: serde_json::json!({
                                "destination": destination,
                                "ip": ip_str,
                                "port": event.port,
                                "family": if event.family == AF_INET { "AF_INET" } else { "AF_INET6" },
                            }),
                        };
                        emit_alert(&alert, alert_tx)?;
                    }
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn emit_alert(alert: &DriftAlert, alert_tx: &broadcast::Sender<String>) -> Result<()> {
    let json = serde_json::to_string(alert)?;
    warn!(alert = %json, "DRIFT ALERT");
    let _ = alert_tx.send(json);
    Ok(())
}

fn format_ip(event: &NetConnectEvent) -> String {
    match event.family {
        AF_INET => Ipv4Addr::from(event.addr_v4).to_string(),
        AF_INET6 => Ipv6Addr::from(event.addr_v6).to_string(),
        other => format!("unknown-family-{other}"),
    }
}

fn cstr_from_bytes(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_bytes<T: Copy>(val: &T) -> &[u8] {
        unsafe { std::slice::from_raw_parts(val as *const T as *const u8, std::mem::size_of::<T>()) }
    }

    #[tokio::test]
    async fn handle_events_in_learn_and_enforce_modes() {
        let unique = now_ms();
        let baseline_path = std::env::temp_dir().join(format!("ebpf_baseline_{unique}.json"));
        let baseline = Arc::new(RwLock::new(BaselineProfile::default()));
        let containers = Arc::new(RwLock::new(HashMap::new()));
        let (tx, mut rx) = broadcast::channel::<String>(16);

        let mut exec_ev = ProcessExecEvent {
            event_type: EVENT_KIND_PROCESS_EXEC,
            pid: 100,
            tgid: 100,
            uid: 0,
            cgroup_id: 42,
            comm: [0; 16],
            filename: [0; 256],
        };
        exec_ev.comm[..2].copy_from_slice(b"sh");
        exec_ev.filename[..7].copy_from_slice(b"/bin/sh");

        handle_ring_event(
            to_bytes(&exec_ev),
            Mode::Learn,
            &baseline_path,
            &baseline,
            &containers,
            &tx,
        )
        .await
        .unwrap();

        assert!(baseline.read().await.is_process_allowed("/bin/sh", "sh"));

        let mut net_ev = NetConnectEvent {
            event_type: EVENT_KIND_NET_CONNECT,
            pid: 101,
            tgid: 101,
            uid: 0,
            cgroup_id: 42,
            family: AF_INET,
            port: 443,
            addr_v4: [1, 1, 1, 1],
            addr_v6: [0; 16],
            comm: [0; 16],
        };
        net_ev.comm[..4].copy_from_slice(b"curl");

        handle_ring_event(
            to_bytes(&net_ev),
            Mode::Enforce,
            &baseline_path,
            &baseline,
            &containers,
            &tx,
        )
        .await
        .unwrap();

        let alert_json = rx.recv().await.unwrap();
        assert!(alert_json.contains("unauthorized_net_connect"));
        assert!(alert_json.contains("1.1.1.1:443"));

        let _ = std::fs::remove_file(&baseline_path);
    }
}
