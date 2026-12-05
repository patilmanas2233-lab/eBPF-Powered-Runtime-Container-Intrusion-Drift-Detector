# Privileged Linux build & runtime container for running the real eBPF backend
# from macOS (Apple Silicon / Intel) or Windows (Docker Desktop / WSL2).
FROM rust:1.95-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    llvm \
    libelf-dev \
    pkg-config \
    docker.io \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN rustup toolchain install nightly --component rust-src && \
    cargo install bpf-linker

WORKDIR /workspace
COPY . .

RUN cargo xtask build-ebpf && \
    cargo build --release --package daemon

ENTRYPOINT ["/workspace/target/release/daemon"]
CMD ["--mode", "enforce", "--ws-addr", "0.0.0.0:9090", "--baseline", "/workspace/state/baseline.json"]
