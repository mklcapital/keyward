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
    use std::time::Duration;

    fn write(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn recipe_fields_round_trip_and_absent_ones_stay_unset() {
        // These two fields are what cause a rotation to seal a recipe.
        // A silent serde drop would store plaintext recreation steps.
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "keyward.toml",
            r#"
[[target]]
name = "b2-service"
provider = "backblaze"
vault = "Personal"
item = "svc"
management_item = "mgmt"
recipe_recipient = "age1-test-recipient"
console_url = "https://console.example/keys?id=1&x=2"

[target.schedule]
interval = "30d"
jitter = "36h"

[[target]]
name = "on-demand"
provider = "aws"
vault = "Personal"
item = "other"
management_item = "mgmt"
"#,
        );
        let before = std::fs::read(&path).unwrap();
        let cfg = load(path.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(cfg.target.len(), 2);

        let sealed = &cfg.target[0];
        assert_eq!(sealed.name, "b2-service");
        assert_eq!(sealed.recipe_recipient.as_deref(), Some("age1-test-recipient"));
        assert_eq!(
            sealed.console_url.as_deref(),
            Some("https://console.example/keys?id=1&x=2")
        );
        assert_eq!(sealed.schedule.as_ref().unwrap().interval, Duration::from_secs(30 * 24 * 3600));
        assert_eq!(sealed.schedule.as_ref().unwrap().jitter, Duration::from_secs(36 * 3600));

        let plain = &cfg.target[1];
        assert_eq!(plain.name, "on-demand");
        assert!(plain.recipe_recipient.is_none());
        assert!(plain.console_url.is_none());
        assert!(plain.schedule.is_none());
    }

    #[test]
    fn a_later_invalid_target_fails_the_whole_file() {
        // One bad target must not load the earlier valid one.
        let dir = tempfile::tempdir().unwrap();
        let body = "\
# KEEP-FILE-BYTES\n\
[[target]]\n\
name = \"alpha\"\n\
provider = \"aws\"\n\
vault = \"Personal\"\n\
item = \"SECRET-ITEM-DO-NOT-ECHO\"\n\
management_item = \"mgmt\"\n\
\n\
[[target]]\n\
name = \"beta\"\n\
vault = \"Personal\"\n\
item = \"svc\"\n\
management_item = \"mgmt\"\n\
";
        let path = write(dir.path(), "keyward.toml", body);
        let err = load(path.to_str().unwrap()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("parsing config"), "{msg}");
        assert!(msg.contains("provider"), "{msg}");
        assert!(!msg.contains("SECRET-ITEM-DO-NOT-ECHO"), "{msg}");
        assert!(!msg.contains("KEEP-FILE-BYTES"), "{msg}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
    }
}
