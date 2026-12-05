use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tracing::{debug, warn};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Metadata for a running Docker container mapped to its cgroup v2 inode ID
/// (or a deterministic hash ID on non-Linux hosts using the Docker polling backend).
#[derive(Clone, Debug, serde::Serialize)]
pub struct ContainerInfo {
    pub cgroup_id: u64,
    pub container_id: String,
    pub name: String,
    pub image: String,
    pub cgroup_path: String,
}

/// Discovers running Docker containers and resolves their cgroup v2 inode IDs on Linux.
///
/// Supports both systemd (`docker-<id>.scope`) and cgroupfs (`docker/<id>`)
/// cgroup v2 layouts, using `docker ps` for metadata enrichment and falling back
/// to scanning `/sys/fs/cgroup` directly when the Docker CLI is unavailable.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn discover_containers(filter: Option<&str>) -> Result<HashMap<u64, ContainerInfo>> {
    discover_containers_with_root(Path::new(CGROUP_ROOT), filter)
}

/// Discovers running Docker containers via `docker ps` for cross-platform polling
/// (used on macOS, Windows, or when `--backend docker-poll` is selected).
pub fn discover_docker_containers(filter: Option<&str>) -> Result<Vec<ContainerInfo>> {
    let cli_entries = list_running_docker_cli()?;
    let cgroup_root = Path::new(CGROUP_ROOT);
    let mut containers = Vec::new();

    for (id, name, image) in cli_entries {
        if let Some(f) = filter {
            if !id.starts_with(f) && name != f {
                continue;
            }
        }
        let (cgroup_id, cgroup_path) = match resolve_docker_cgroup_path(cgroup_root, &id) {
            Some(path) => (
                cgroup_inode_id(&path).unwrap_or_else(|_| fnv1a_64(id.as_bytes())),
                path.display().to_string(),
            ),
            None => (fnv1a_64(id.as_bytes()), format!("docker://{id}")),
        };

        containers.push(ContainerInfo {
            cgroup_id,
            container_id: id,
            name,
            image,
            cgroup_path,
        });
    }

    Ok(containers)
}

fn discover_containers_with_root(
    cgroup_root: &Path,
    filter: Option<&str>,
) -> Result<HashMap<u64, ContainerInfo>> {
    let mut containers = HashMap::new();

    match list_running_docker_cli() {
        Ok(cli_entries) => {
            for (id, name, image) in cli_entries {
                if let Some(f) = filter {
                    if !id.starts_with(f) && name != f {
                        continue;
                    }
                }
                if let Some(path) = resolve_docker_cgroup_path(cgroup_root, &id) {
                    match cgroup_inode_id(&path) {
                        Ok(cgroup_id) => {
                            containers.insert(
                                cgroup_id,
                                ContainerInfo {
                                    cgroup_id,
                                    container_id: id,
                                    name,
                                    image,
                                    cgroup_path: path.display().to_string(),
                                },
                            );
                        }
                        Err(err) => {
                            warn!(path = %path.display(), error = %err, "failed to stat container cgroup");
                        }
                    }
                } else {
                    debug!(container_id = %id, "cgroup v2 directory not found for running container");
                }
            }
        }
        Err(err) => {
            debug!(error = %err, "docker CLI unavailable, scanning cgroupfs directly");
            for (id, path) in scan_cgroupfs_for_docker(cgroup_root)? {
                if let Some(f) = filter {
                    if !id.starts_with(f) {
                        continue;
                    }
                }
                if let Ok(cgroup_id) = cgroup_inode_id(&path) {
                    let short_name = id.chars().take(12).collect::<String>();
                    containers.insert(
                        cgroup_id,
                        ContainerInfo {
                            cgroup_id,
                            container_id: id,
                            name: short_name,
                            image: "unknown".to_string(),
                            cgroup_path: path.display().to_string(),
                        },
                    );
                }
            }
        }
    }

    Ok(containers)
}

/// Resolves the cgroup v2 directory path for a given full Docker container ID.
pub fn resolve_docker_cgroup_path(cgroup_root: &Path, container_id: &str) -> Option<PathBuf> {
    let candidates = [
        cgroup_root
            .join("system.slice")
            .join(format!("docker-{container_id}.scope")),
        cgroup_root.join("docker").join(container_id),
    ];

    candidates.into_iter().find(|p| p.exists())
}

/// Returns the cgroup v2 ID (`st_ino`) matching `bpf_get_current_cgroup_id()` on Unix.
#[cfg(unix)]
pub fn cgroup_inode_id(path: &Path) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to read metadata for {}", path.display()))?;
    Ok(meta.ino())
}

#[cfg(not(unix))]
pub fn cgroup_inode_id(path: &Path) -> Result<u64> {
    anyhow::bail!(
        "cgroupfs inode lookup is unavailable on this OS ({})",
        path.display()
    )
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn list_running_docker_cli() -> Result<Vec<(String, String, String)>> {
    let output = Command::new("docker")
        .args(["ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"])
        .output()
        .context("failed to execute `docker ps`")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("docker ps exited with {}: {}", output.status, stderr.trim());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut result = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let id = parts.next().unwrap_or_default().trim().to_string();
        let name = parts.next().unwrap_or_default().trim().to_string();
        let image = parts.next().unwrap_or_default().trim().to_string();
        if !id.is_empty() {
            result.push((id, name, image));
        }
    }
    Ok(result)
}

fn scan_cgroupfs_for_docker(cgroup_root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();

    let system_slice = cgroup_root.join("system.slice");
    if let Ok(entries) = fs::read_dir(&system_slice) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if let Some(rest) = name_str.strip_prefix("docker-") {
                if let Some(id) = rest.strip_suffix(".scope") {
                    if entry.path().is_dir() {
                        found.push((id.to_string(), entry.path()));
                    }
                }
            }
        }
    }

    let docker_dir = cgroup_root.join("docker");
    if let Ok(entries) = fs::read_dir(&docker_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let id = entry.file_name().to_string_lossy().to_string();
                if id.len() >= 12 && id.chars().all(|c| c.is_ascii_hexdigit()) {
                    found.push((id, path));
                }
            }
        }
    }

    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn resolves_systemd_and_cgroupfs_layouts() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("ebpf_cgroup_test_{unique}"));
        let id_systemd = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id_cgroupfs = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        let systemd_path = tmp
            .join("system.slice")
            .join(format!("docker-{id_systemd}.scope"));
        let cgroupfs_path = tmp.join("docker").join(id_cgroupfs);
        fs::create_dir_all(&systemd_path).unwrap();
        fs::create_dir_all(&cgroupfs_path).unwrap();

        assert_eq!(
            resolve_docker_cgroup_path(&tmp, id_systemd).as_deref(),
            Some(systemd_path.as_path())
        );
        assert_eq!(
            resolve_docker_cgroup_path(&tmp, id_cgroupfs).as_deref(),
            Some(cgroupfs_path.as_path())
        );
        #[cfg(unix)]
        assert!(cgroup_inode_id(&systemd_path).unwrap() > 0);

        let scanned = scan_cgroupfs_for_docker(&tmp).unwrap();
        assert_eq!(scanned.len(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }
}
