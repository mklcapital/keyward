//! TOML configuration: which credentials to rotate, and where they live.
use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub target: Vec<Target>,
}

/// One rotatable credential.
///
/// `item` is the *service* credential that gets rotated. `management_item` is a
/// separate, least-privilege credential whose only power is to create/delete keys
/// for this provider — never full account admin.
#[derive(Debug, Deserialize, Clone)]
pub struct Target {
    pub name: String,
    pub provider: String,
    pub vault: String,
    pub item: String,
    #[serde(default = "d_keyid")]
    pub field_key_id: String,
    #[serde(default = "d_secret")]
    pub field_secret: String,

    pub management_item: String,
    #[serde(default = "d_keyid")]
    pub mgmt_field_key_id: String,
    #[serde(default = "d_secret")]
    pub mgmt_field_secret: String,

    #[serde(default = "d_prefix")]
    pub key_name_prefix: String,

    /// Optional rotation schedule. Absent = this target is rotated only on demand.
    #[serde(default)]
    pub schedule: Option<Schedule>,

    /// Optional age recipient (`age1...` public key) to envelope-encrypt this
    /// target's *recreation recipe* at rotation time. When set, keyward seals a
    /// zero-knowledge recipe (how the key was minted) that only the matching age
    /// identity can open. The console URL for re-minting, if any.
    #[serde(default)]
    pub recipe_recipient: Option<String>,
    #[serde(default)]
    pub console_url: Option<String>,
}

/// Scheduled-rotation policy for one target.
///
/// Rotations fire every `interval`, plus a uniformly-random offset in
/// `[-jitter, +jitter]` so a fleet's rotations don't all fire predictably at the
/// same instant (PRODUCT-VISION requirement 4). Both are written in humantime
/// notation, e.g. `interval = "30d"`, `jitter = "36h"`, `jitter = "90min"`.
#[derive(Debug, Deserialize, Clone)]
pub struct Schedule {
    /// Base rotation period, e.g. "30d", "12h", "1week".
    #[serde(with = "humantime_serde")]
    pub interval: std::time::Duration,
    /// Max random +/- offset applied to each interval, e.g. "36h", "90min".
    /// Defaults to zero (no jitter).
    #[serde(with = "humantime_serde", default = "d_zero")]
    pub jitter: std::time::Duration,
}

fn d_keyid() -> String { "keyID".into() }
fn d_secret() -> String { "applicationKey".into() }
fn d_prefix() -> String { "keyward".into() }
fn d_zero() -> std::time::Duration { std::time::Duration::ZERO }

pub fn load(path: &str) -> Result<Config> {
    let s = std::fs::read_to_string(path).with_context(|| format!("reading config {path}"))?;
    toml::from_str(&s).context("parsing config TOML")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_cfg(raw: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyward.toml");
        std::fs::write(&path, raw).unwrap();
        (dir, path)
    }

    #[test]
    fn unitless_one_is_not_a_duration() {
        // humantime accepts a bare "0" and rejects every other unitless number.
        // "1" must not become 1s or 1ns, and a bad jitter must not leave the
        // 30d interval loaded with jitter defaulted to zero.
        let interval_only = "\
[[target]]
name = \"alpha\"
provider = \"aws\"
vault = \"v\"
item = \"i\"
management_item = \"m\"
console_url = \"KEEP-FILE-BYTES\"

[target.schedule]
interval = \"1\"
";
        let (_dir, path) = write_cfg(interval_only);
        let err = load(path.to_str().unwrap()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("parsing config"), "got: {msg}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), interval_only);
        assert!(std::fs::read_to_string(&path).unwrap().contains("KEEP-FILE-BYTES"));

        let jitter_only = "\
[[target]]
name = \"alpha\"
provider = \"aws\"
vault = \"v\"
item = \"i\"
management_item = \"m\"
console_url = \"KEEP-FILE-BYTES\"

[target.schedule]
interval = \"30d\"
jitter = \"1\"
";
        let (_dir, path) = write_cfg(jitter_only);
        let err = load(path.to_str().unwrap()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("parsing config"), "got: {msg}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), jitter_only);
        assert!(std::fs::read_to_string(&path).unwrap().contains("interval = \"30d\""));
        assert!(std::fs::read_to_string(&path).unwrap().contains("KEEP-FILE-BYTES"));
    }
}
