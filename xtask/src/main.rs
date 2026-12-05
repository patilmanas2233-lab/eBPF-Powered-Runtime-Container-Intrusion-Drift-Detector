use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::Command;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum BpfTarget {
    #[value(name = "bpfel-unknown-none")]
    Bpfel,
    #[value(name = "bpfeb-unknown-none")]
    Bpfeb,
}

impl BpfTarget {
    fn as_str(self) -> &'static str {
        match self {
            Self::Bpfel => "bpfel-unknown-none",
            Self::Bpfeb => "bpfeb-unknown-none",
        }
    }
}

#[derive(Parser)]
#[command(name = "xtask", about = "Build and run helpers for the eBPF detector")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Compile the eBPF kernel crate (`ebpf/`) using nightly + bpf-linker (Linux or cross-build).
    BuildEbpf {
        #[arg(long, value_enum, default_value_t = BpfTarget::Bpfel)]
        target: BpfTarget,
        #[arg(long, default_value_t = true)]
        release: bool,
    },
    /// Build and run the detector (`eBPF` on Linux, `docker-poll` on macOS/Windows).
    Run {
        #[arg(long, value_enum, default_value_t = BpfTarget::Bpfel)]
        target: BpfTarget,
        #[arg(last = true)]
        daemon_args: Vec<String>,
    },
    /// Build and run the full Linux eBPF collector inside a privileged Docker container
    /// (works on macOS, Windows with Docker Desktop/WSL2, and Linux).
    RunDocker {
        #[arg(last = true)]
        daemon_args: Vec<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::BuildEbpf { target, release } => build_ebpf(target, release),
        Commands::Run {
            target,
            daemon_args,
        } => {
            if cfg!(target_os = "linux") {
                build_ebpf(target, true)?;
            }
            build_daemon()?;
            run_daemon(target, &daemon_args)
        }
        Commands::RunDocker { daemon_args } => run_docker(&daemon_args),
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask crate must live under workspace root")
        .to_path_buf()
}

fn build_ebpf(target: BpfTarget, release: bool) -> Result<()> {
    let root = workspace_root();
    let ebpf_dir = root.join("ebpf");
    let target_dir = root.join("target");

    let mut cmd = Command::new("cargo");
    cmd.current_dir(&ebpf_dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .args([
            "+nightly",
            "build",
            "--target",
            target.as_str(),
            "-Z",
            "build-std=core",
            "--target-dir",
        ])
        .arg(&target_dir);

    if release {
        cmd.arg("--release");
    }

    let status = cmd
        .status()
        .context("failed to invoke `cargo +nightly build` for ebpf crate")?;
    if !status.success() {
        bail!("eBPF build failed with exit status {status}");
    }

    let profile = if release { "release" } else { "debug" };
    let artifact = target_dir
        .join(target.as_str())
        .join(profile)
        .join("detector-ebpf");
    println!("Built eBPF ELF: {}", artifact.display());
    Ok(())
}

fn build_daemon() -> Result<()> {
    let status = Command::new("cargo")
        .current_dir(workspace_root())
        .args(["build", "--release", "--package", "daemon"])
        .status()
        .context("failed to build daemon")?;
    if !status.success() {
        bail!("daemon build failed with exit status {status}");
    }
    Ok(())
}

fn run_daemon(target: BpfTarget, daemon_args: &[String]) -> Result<()> {
    let root = workspace_root();
    let exe_name = if cfg!(windows) { "daemon.exe" } else { "daemon" };
    let bin = root.join("target/release").join(exe_name);

    let mut cmd = if cfg!(target_os = "linux") {
        let ebpf_path = root
            .join("target")
            .join(target.as_str())
            .join("release/detector-ebpf");
        let mut c = Command::new("sudo");
        c.arg("-E")
            .arg(&bin)
            .arg("--ebpf-path")
            .arg(&ebpf_path);
        c
    } else {
        Command::new(&bin)
    };

    cmd.args(daemon_args);

    let status = cmd.status().context("failed to execute daemon")?;
    if !status.success() {
        bail!("daemon exited with status {status}");
    }
    Ok(())
}

fn run_docker(daemon_args: &[String]) -> Result<()> {
    let root = workspace_root();
    let build_status = Command::new("docker")
        .current_dir(&root)
        .args(["build", "-t", "ebpf-drift-detector:latest", "."])
        .status()
        .context("failed to run `docker build`")?;
    if !build_status.success() {
        bail!("docker build failed with status {build_status}");
    }

    let mut cmd = Command::new("docker");
    cmd.current_dir(&root).args([
        "run",
        "--rm",
        "-it",
        "--privileged",
        "--pid=host",
        "--net=host",
        "-v",
        "/sys/fs/cgroup:/sys/fs/cgroup:ro",
        "-v",
        "/sys/kernel/debug:/sys/kernel/debug:ro",
        "-v",
        "/var/run/docker.sock:/var/run/docker.sock",
        "-v",
    ]);
    cmd.arg(format!("{}:/workspace/state", root.display()));
    cmd.arg("ebpf-drift-detector:latest");
    cmd.args(daemon_args);

    let status = cmd.status().context("failed to run detector container")?;
    if !status.success() {
        bail!("docker run exited with status {status}");
    }
    Ok(())
}
