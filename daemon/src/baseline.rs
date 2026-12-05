use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// JSON baseline profile defining permitted runtime process executions and
/// outbound network destinations for monitored containers.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BaselineProfile {
    #[serde(default)]
    pub allowed_processes: BTreeSet<String>,
    #[serde(default)]
    pub allowed_comms: BTreeSet<String>,
    #[serde(default)]
    pub allowed_destinations: BTreeSet<String>,
}

impl BaselineProfile {
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read baseline file {}", path.display()))?;
        let profile: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse baseline JSON {}", path.display()))?;
        Ok(profile)
    }

    pub fn load_required(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("baseline file not found or unreadable: {}", path.display()))?;
        let profile: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse baseline JSON {}", path.display()))?;
        Ok(profile)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, format!("{json}\n"))
            .with_context(|| format!("failed to write baseline file {}", path.display()))?;
        Ok(())
    }

    /// Records a process execution into the baseline, returning `true` if modified.
    pub fn learn_process(&mut self, filename: &str, comm: &str) -> bool {
        let mut changed = false;
        if !filename.is_empty() {
            changed |= self.allowed_processes.insert(filename.to_string());
        }
        if !comm.is_empty() {
            changed |= self.allowed_comms.insert(comm.to_string());
        }
        changed
    }

    /// Records a network destination (`ip:port`) into the baseline, returning `true` if modified.
    pub fn learn_destination(&mut self, destination: &str) -> bool {
        if destination.is_empty() {
            return false;
        }
        self.allowed_destinations.insert(destination.to_string())
    }

    pub fn is_process_allowed(&self, filename: &str, comm: &str) -> bool {
        if !filename.is_empty() && self.allowed_processes.contains(filename) {
            return true;
        }
        if filename.is_empty() && !comm.is_empty() && self.allowed_comms.contains(comm) {
            return true;
        }
        false
    }

    pub fn is_destination_allowed(&self, ip: &str, port: u16) -> bool {
        let exact = format!("{ip}:{port}");
        let wildcard_port = format!("{ip}:*");
        self.allowed_destinations.contains(&exact)
            || self.allowed_destinations.contains(&wildcard_port)
            || self.allowed_destinations.contains("*")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learn_and_enforce_process_and_network() {
        let mut profile = BaselineProfile::default();
        assert!(profile.learn_process("/bin/busybox", "sh"));
        assert!(!profile.learn_process("/bin/busybox", "sh"));
        assert!(profile.learn_destination("127.0.0.1:53"));

        assert!(profile.is_process_allowed("/bin/busybox", "sh"));
        assert!(!profile.is_process_allowed("/usr/bin/curl", "curl"));

        assert!(profile.is_destination_allowed("127.0.0.1", 53));
        assert!(!profile.is_destination_allowed("93.184.216.34", 80));
    }
}
