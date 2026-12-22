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

    fn write_config(raw: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyward.toml");
        std::fs::write(&path, raw).unwrap();
        (dir, path.to_str().unwrap().to_string())
    }

    fn assert_parse_fails_closed(raw: &str, field: &str) {
        let (_dir, path) = write_config(raw);
        let err = load(&path).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("parsing config"), "{msg}");
        assert!(msg.contains(field), "{msg}");
        assert!(!msg.contains("SECRET-ITEM-DO-NOT-ECHO"), "{msg}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    }

    #[test]
    fn missing_vault_fails_closed_without_echoing_the_service_item() {
        // A missing vault must not invent a store location. Reading or writing
        // the wrong vault would rotate a credential the operator did not name.
        assert_parse_fails_closed(
            r#"
[[target]]
name = "alpha"
provider = "aws"
item = "SECRET-ITEM-DO-NOT-ECHO"
management_item = "mgmt"
"#,
            "vault",
        );
    }

    #[test]
    fn missing_item_fails_closed_without_echoing_the_management_item() {
        // The service item is the credential that gets overwritten. Defaulting
        // it would mint into an unnamed 1Password item.
        let raw = r#"
[[target]]
name = "alpha"
provider = "aws"
vault = "Personal"
management_item = "SECRET-ITEM-DO-NOT-ECHO"
"#;
        assert_parse_fails_closed(raw, "item");
    }

    #[test]
    fn missing_name_fails_closed_without_echoing_the_service_item() {
        // The target name is how rotate and the scheduler address a credential.
        // An unnamed target must not load under a generated label.
        assert_parse_fails_closed(
            r#"
[[target]]
provider = "aws"
vault = "Personal"
item = "SECRET-ITEM-DO-NOT-ECHO"
management_item = "mgmt"
"#,
            "name",
        );
    }

    #[test]
    fn omitted_jitter_defaults_to_zero_and_custom_fields_load() {
        // A schedule with only an interval must not invent jitter. Custom
        // 1Password field names must load as written so rotation reads the
        // fields the operator configured, not the B2 defaults.
        let raw = r#"
[[target]]
name = "alpha"
provider = "cloudflare"
vault = "Personal"
item = "SECRET-ITEM-DO-NOT-ECHO"
field_key_id = "access_key_id"
field_secret = "secret_access_key"
management_item = "mgmt"
mgmt_field_key_id = "mgmt_id"
mgmt_field_secret = "mgmt_secret"
key_name_prefix = "custom-prefix"

[target.schedule]
interval = "30d"
"#;
        let (_dir, path) = write_config(raw);
        let cfg = load(&path).unwrap();
        assert_eq!(cfg.target.len(), 1);
        let t = &cfg.target[0];
        assert_eq!(t.name, "alpha");
        assert_eq!(t.provider, "cloudflare");
        assert_eq!(t.vault, "Personal");
        assert_eq!(t.item, "SECRET-ITEM-DO-NOT-ECHO");
        assert_eq!(t.field_key_id, "access_key_id");
        assert_eq!(t.field_secret, "secret_access_key");
        assert_eq!(t.management_item, "mgmt");
        assert_eq!(t.mgmt_field_key_id, "mgmt_id");
        assert_eq!(t.mgmt_field_secret, "mgmt_secret");
        assert_eq!(t.key_name_prefix, "custom-prefix");
        let sched = t.schedule.as_ref().expect("schedule");
        assert_eq!(sched.interval, std::time::Duration::from_secs(30 * 24 * 3600));
        assert_eq!(sched.jitter, std::time::Duration::ZERO);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    }
}
