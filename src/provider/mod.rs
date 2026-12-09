//! Provider abstraction. Each cloud service implements `Provider`; adding a new
//! service is one file + one match arm, nothing else in the codebase changes.
use crate::model::{Credential, KeyInfo};
use anyhow::Result;
use async_trait::async_trait;

pub mod aws;
pub mod backblaze;
pub mod cloudflare;

#[async_trait]
pub trait Provider: Send + Sync {
    fn id(&self) -> &'static str;

    /// List existing keys, so the orchestrator can find the one being replaced
    /// and copy its scope (least-privilege preservation).
    async fn list_keys(&self, mgmt: &Credential) -> Result<Vec<KeyInfo>>;

    /// Mint a new credential. If `like` is given, match its capabilities/scope.
    async fn create_key(&self, mgmt: &Credential, name: &str, like: Option<&KeyInfo>) -> Result<Credential>;

    /// Prove a credential works with a cheap read call, before we rely on it.
    async fn verify_key(&self, cred: &Credential) -> Result<()>;

    /// Revoke/delete an old key by id.
    async fn revoke_key(&self, mgmt: &Credential, key_id: &str) -> Result<()>;
}

pub fn get(name: &str) -> Result<Box<dyn Provider>> {
    match name {
        "backblaze" | "b2" => Ok(Box::new(backblaze::Backblaze::new())),
        "cloudflare" | "r2" => Ok(Box::new(cloudflare::Cloudflare::new())),
        "aws" => Ok(Box::new(aws::Aws::new())),
        other => anyhow::bail!("unknown provider: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::get;

    #[test]
    fn surrounding_whitespace_is_not_a_provider_alias() {
        // Trimming before the match would route "aws " at the real AWS
        // provider. The supplied spelling is the whole error.
        for name in [" aws", "aws ", "aws\n", "b2\t", "r2 ", ""] {
            match get(name) {
                Err(err) => assert_eq!(err.to_string(), format!("unknown provider: {name}")),
                Ok(_) => panic!("whitespace must not select a provider: {name:?}"),
            }
        }
    }
}
