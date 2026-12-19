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

    fn write(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    const TARGET: &str = r#"
[[target]]
name = "alpha"
provider = "aws"
vault = "Personal"
item = "SECRET-ITEM-DO-NOT-ECHO"
management_item = "mgmt"
recipe_recipient = "age1-test-recipient"
"#;

    #[test]
    fn missing_config_fails_closed_without_inventing_targets() {
        // A missing file must not look like an empty successful load.
        // `rotate --all` on an invented empty config would skip every credential.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist.toml");
        let err = load(path.to_str().unwrap()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("reading config"), "{msg}");
        assert!(msg.contains("does-not-exist.toml"), "{msg}");
        assert!(!msg.contains("SECRET-ITEM-DO-NOT-ECHO"), "{msg}");
        assert!(!path.exists());
    }

    #[test]
    fn empty_config_loads_zero_targets_and_keeps_the_file() {
        // An empty file is valid TOML with no targets. It must stay empty
        // rather than being rewritten or treated as a parse failure that
        // hides a later repair.
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "empty.toml", b"");
        let cfg = load(path.to_str().unwrap()).unwrap();
        assert!(cfg.target.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), b"");
    }

    #[test]
    fn utf8_bom_still_loads_the_named_target() {
        // Editors sometimes save TOML with a BOM. Dropping the target would
        // make `rotate alpha` report no match while the credential stays live.
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = b"\xef\xbb\xbf".to_vec();
        bytes.extend_from_slice(TARGET.as_bytes());
        let path = write(dir.path(), "bom.toml", &bytes);
        let before = std::fs::read(&path).unwrap();
        let cfg = load(path.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(cfg.target.len(), 1);
        assert_eq!(cfg.target[0].name, "alpha");
        assert_eq!(cfg.target[0].provider, "aws");
        assert_eq!(cfg.target[0].item, "SECRET-ITEM-DO-NOT-ECHO");
        assert_eq!(cfg.target[0].management_item, "mgmt");
        assert_eq!(
            cfg.target[0].recipe_recipient.as_deref(),
            Some("age1-test-recipient")
        );
        assert_eq!(cfg.target[0].field_key_id, "keyID");
        assert_eq!(cfg.target[0].key_name_prefix, "keyward");
    }

    #[test]
    fn invalid_utf8_config_fails_closed_and_keeps_the_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let raw = b"\xff\xfe[[target]]\nname = \"SECRET-ITEM-DO-NOT-ECHO\"\n";
        let path = write(dir.path(), "bad.toml", raw);
        let err = load(path.to_str().unwrap()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("reading config"), "{msg}");
        assert!(!msg.contains("SECRET-ITEM-DO-NOT-ECHO"), "{msg}");
        assert!(!msg.contains("parsing config"), "{msg}");
        assert_eq!(std::fs::read(&path).unwrap(), raw);
    }
}
