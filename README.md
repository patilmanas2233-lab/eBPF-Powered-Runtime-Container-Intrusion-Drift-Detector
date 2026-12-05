# eBPF Runtime Container Intrusion & Drift Detector

An MVP multi-crate Rust security detector built with [Aya](https://aya-rs.dev/) that monitors running Docker containers, compares runtime process executions and outbound network connections against a JSON baseline profile (`baseline.json`), and streams drift alerts over a local WebSocket (`ws://127.0.0.1:9090/alerts`).

## Platform Support & Backends

| Platform | Default Backend (`--backend auto`) | How It Works |
| --- | --- | --- |
| **Linux** (kernel `>= 5.8`, cgroup v2) | `ebpf` | Loads kernel eBPF tracepoints (`sched:sched_process_exec`, `syscalls:sys_enter_connect`) via `aya::Ebpf`, filters in-kernel using `MONITORED_CGROUPS`, and streams via `RingBuf`. |
| **macOS** & **Windows** | `docker-poll` | Natively compiles and runs `daemon` on macOS/Windows, polls `docker ps` / `docker top` / `/proc/net/tcp{,6}` inside running containers, evaluates the exact same `baseline.json` rules, and streams JSON alerts on `ws://127.0.0.1:9090/alerts`. |
| **macOS** & **Windows** (Full eBPF in Docker/VM) | `ebpf` inside Linux container/VM | Use `Dockerfile` (`cargo xtask run-docker`) or VS Code **Remote - SSH** into a Linux VM to run the real kernel eBPF backend. |

> **Note:** Native kernel eBPF requires a Linux kernel; on macOS and Windows, the native `docker-poll` backend runs via Docker CLI polling (so ultra-short-lived processes between poll ticks can be missed compared to Linux eBPF).

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `common/` | `#![no_std]` `#[repr(C)]` telemetry structs (`ProcessExecEvent`, `NetConnectEvent`) shared between kernel eBPF and userspace (`aya::Pod` on Linux). |
| `ebpf/` | Excluded from root workspace; `#![no_std]` eBPF programs attaching to `sched_process_exec` and `sys_enter_connect`, filtering by `MONITORED_CGROUPS` (`HashMap<u64, u8>`) and emitting telemetry to `EVENTS` (`RingBuf`). |
| `daemon/` | Cross-platform Tokio daemon supporting both `--backend ebpf` (Linux) and `--backend docker-poll` (macOS/Windows/Linux), JSON baseline (`--mode learn` / `--mode enforce`), and WebSocket server (`ws://127.0.0.1:9090/alerts`). |
| `xtask/` | Cross-platform helper commands (`cargo xtask build-ebpf`, `cargo xtask run`, `cargo xtask run-docker`). |

---

## Running on macOS & Windows (VS Code or Terminal)

### Option 1: Native `docker-poll` Backend (No Linux VM Setup Required)

Make sure **Docker Desktop** (or OrbStack/Colima on Mac, or Docker Desktop/WSL2 on Windows) is running, then run directly from VS Code's integrated terminal:

```bash
# Check & test natively on macOS or Windows
cargo check --workspace
cargo test --workspace

# 1. Start a target Alpine container
docker run -d --name alpine-target alpine:latest sleep 3600

# 2. Learn baseline.json (auto-selects --backend docker-poll on macOS/Windows)
cargo run --package daemon -- --mode learn --baseline baseline.json --container alpine-target

# Exercise expected container activity in another terminal, then press Ctrl+C to save baseline.json
docker exec alpine-target /bin/sh -c "sleep 3"

# 3. Enforce baseline and stream alerts on ws://127.0.0.1:9090/alerts
cargo run --package daemon -- --mode enforce --baseline baseline.json --container alpine-target
```

### Option 2: Real Linux eBPF Collector via Docker (`cargo xtask run-docker`)

From macOS or Windows (PowerShell / Git Bash / VS Code terminal) with Docker running:

```bash
cargo xtask run-docker -- --mode enforce --baseline /workspace/state/baseline.json
```

*(Requires Docker Desktop's Linux VM kernel to support BTF/debugfs/RingBuf; for guaranteed full kernel control on Apple Silicon or Windows, use **VS Code Remote - SSH** into an Ubuntu/Debian VM.)*

---

## Running Natively on Linux (Full eBPF Backend)

### Prerequisites

1. Linux kernel `>= 5.8` with cgroup v2 and BTF (`/sys/kernel/btf/vmlinux`).
2. Rust toolchains & `bpf-linker`:
   ```bash
   rustup toolchain install stable
   rustup toolchain install nightly --component rust-src
   cargo install bpf-linker
   ```
3. Docker + `CAP_BPF` / `CAP_PERFMON` / `CAP_SYS_ADMIN` (or `sudo`).

### Build Commands

#### Using `cargo xtask` (Recommended)

```bash
# Build the eBPF kernel bytecode (`target/bpfel-unknown-none/release/detector-ebpf`)
cargo xtask build-ebpf

# Build the userspace daemon
cargo build --release --package daemon
```

For big-endian hosts:
```bash
cargo xtask build-ebpf --target bpfeb-unknown-none
```

#### Direct `bpf-linker` / `cargo` Build

```bash
(cd ebpf && cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core --target-dir ../target)
cargo build --release --package daemon

# Optional: embed the compiled eBPF ELF directly into the daemon binary
cargo build --release --package daemon --features embed-ebpf
```

---

## Step-by-Step Verification Runbook (Alpine Docker Container)

### 1. Start a target Alpine container

```bash
docker run -d --name alpine-target alpine:latest sleep 3600
```

### 2. Learn the baseline profile (`--mode learn`)

On Linux (eBPF backend):
```bash
sudo ./target/release/daemon \
  --mode learn \
  --baseline baseline.json \
  --container alpine-target \
  --ebpf-path target/bpfel-unknown-none/release/detector-ebpf
```

On macOS / Windows (`docker-poll` backend):
```bash
cargo run --package daemon -- \
  --mode learn \
  --baseline baseline.json \
  --container alpine-target
```

Exercise expected behavior inside the container, then stop the daemon with `Ctrl+C` and inspect `baseline.json`:

```bash
docker exec alpine-target /bin/sh -c "ls /tmp && echo healthy"
cat baseline.json
```

### 3. Enforce the baseline (`--mode enforce`)

On Linux:
```bash
sudo ./target/release/daemon \
  --mode enforce \
  --baseline baseline.json \
  --container alpine-target \
  --ws-addr 127.0.0.1:9090 \
  --ebpf-path target/bpfel-unknown-none/release/detector-ebpf
```

On macOS / Windows:
```bash
cargo run --package daemon -- \
  --mode enforce \
  --baseline baseline.json \
  --container alpine-target \
  --ws-addr 127.0.0.1:9090
```

### 4. Subscribe to the WebSocket alert stream

```bash
websocat ws://127.0.0.1:9090/alerts
```

Or with Python (`pip install websockets`):
```bash
python3 -c '
import asyncio, websockets
async def main():
    async with websockets.connect("ws://127.0.0.1:9090/alerts") as ws:
        while True:
            print(await ws.recv())
asyncio.run(main())
'
```

### 5. Trigger unexpected process & network drift

```bash
# Unexpected process execution
docker exec alpine-target /bin/sh -c "sleep 5"

# Unauthorized outbound network connection
docker exec alpine-target /bin/sh -c "nc -w 2 1.1.1.1 80 || true"
```

### 6. Clean up

```bash
docker rm -f alpine-target
```
