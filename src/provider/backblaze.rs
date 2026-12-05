//! Backblaze B2 provider (fully implemented).
//!
//! Rotation preserves the old key's capabilities and bucket restriction, so the
//! new key is never broader than the one it replaces.
use super::Provider;
use crate::model::{Credential, KeyInfo};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use base64::Engine;
use serde_json::{json, Value};

const AUTH_URL: &str = "https://api.backblazeb2.com/b2api/v3/b2_authorize_account";

/// One `b2_list_keys` entry. Non-string ids, names, capabilities, and bucket
/// ids are dropped rather than stringified into the scope we would copy.
fn key_info_from_value(k: &Value) -> KeyInfo {
    KeyInfo {
        key_id: k["applicationKeyId"].as_str().unwrap_or_default().to_string(),
        name: k["keyName"].as_str().map(String::from),
        capabilities: k["capabilities"]
            .as_array()
            .map(|c| c.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default(),
        bucket_id: k["bucketId"].as_str().map(String::from),
    }
}

fn key_list_from_response(v: &Value) -> Vec<KeyInfo> {
    v["keys"].as_array().cloned().unwrap_or_default().iter().map(key_info_from_value).collect()
}

pub struct Backblaze {
    http: reqwest::Client,
}

struct Auth {
    token: String,
    api_url: String,
    account_id: String,
}

impl Backblaze {
    pub fn new() -> Self {
        Self { http: reqwest::Client::new() }
    }

    async fn authorize(&self, cred: &Credential) -> Result<Auth> {
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", cred.key_id, cred.secret));
        let v: serde_json::Value = self
            .http
            .get(AUTH_URL)
            .header("Authorization", format!("Basic {basic}"))
            .send()
            .await?
            .error_for_status()
            .context("B2 authorize failed")?
            .json()
            .await?;
        Ok(Auth {
            token: v["authorizationToken"].as_str().unwrap_or_default().to_string(),
            api_url: v["apiInfo"]["storageApi"]["apiUrl"]
                .as_str()
                .ok_or_else(|| anyhow!("B2 authorize: no storage apiUrl"))?
                .to_string(),
            account_id: v["accountId"].as_str().unwrap_or_default().to_string(),
        })
    }
}

#[async_trait]
impl Provider for Backblaze {
    fn id(&self) -> &'static str {
        "backblaze"
    }

    async fn list_keys(&self, mgmt: &Credential) -> Result<Vec<KeyInfo>> {
        let a = self.authorize(mgmt).await?;
        let v: serde_json::Value = self
            .http
            .post(format!("{}/b2api/v3/b2_list_keys", a.api_url))
            .header("Authorization", &a.token)
            .json(&json!({ "accountId": a.account_id, "maxKeyCount": 1000 }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(key_list_from_response(&v))
    }

    async fn create_key(&self, mgmt: &Credential, name: &str, like: Option<&KeyInfo>) -> Result<Credential> {
        let a = self.authorize(mgmt).await?;
        let caps: Vec<String> = like
            .map(|k| k.capabilities.clone())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| vec!["listBuckets".into(), "listFiles".into(), "readFiles".into()]);
        let mut body = json!({ "accountId": a.account_id, "capabilities": caps, "keyName": name });
        if let Some(b) = like.and_then(|k| k.bucket_id.as_ref()) {
            body["bucketId"] = json!(b);
        }
        let v: serde_json::Value = self
            .http
            .post(format!("{}/b2api/v3/b2_create_key", a.api_url))
            .header("Authorization", &a.token)
            .json(&body)
            .send()
            .await?
            .error_for_status()
            .context("B2 create_key failed")?
            .json()
            .await?;
        let mut cred = Credential::new(
            v["applicationKeyId"].as_str().ok_or_else(|| anyhow!("no applicationKeyId"))?,
            v["applicationKey"].as_str().ok_or_else(|| anyhow!("no applicationKey"))?,
        );
        cred.extra.insert("capabilities".into(), caps.join(","));
        Ok(cred)
    }

    async fn verify_key(&self, cred: &Credential) -> Result<()> {
        self.authorize(cred)
            .await
            .map(|_| ())
            .context("new B2 key failed verification (could not authorize)")
    }

    async fn revoke_key(&self, mgmt: &Credential, key_id: &str) -> Result<()> {
        let a = self.authorize(mgmt).await?;
        self.http
            .post(format!("{}/b2api/v3/b2_delete_key", a.api_url))
            .header("Authorization", &a.token)
            .json(&json!({ "applicationKeyId": key_id }))
            .send()
            .await?
            .error_for_status()
            .context("B2 delete_key failed")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_keys_keep_only_string_scope_fields() {
        // A number, null, or object must not become a capability or a bucket
        // restriction. Stringifying them would mint a different scope.
        let listed = key_list_from_response(&json!({
            "keys": [{
                "applicationKeyId": "key-1",
                "keyName": 7,
                "capabilities": ["readFiles", 1, null, "listFiles", {"name": "deleteFiles"}],
                "bucketId": "bucket-tight"
            }]
        }));
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key_id, "key-1");
        assert_eq!(listed[0].name, None);
        assert_eq!(listed[0].capabilities, vec!["readFiles".to_string(), "listFiles".to_string()]);
        assert_eq!(listed[0].bucket_id.as_deref(), Some("bucket-tight"));
        assert!(!listed[0].capabilities.iter().any(|c| c == "1" || c.contains("deleteFiles") || c == "null"));

        let scalars = key_list_from_response(&json!({
            "keys": [{
                "applicationKeyId": 9,
                "keyName": "named",
                "capabilities": "readFiles",
                "bucketId": 3
            }]
        }));
        assert_eq!(scalars.len(), 1);
        assert_eq!(scalars[0].key_id, "");
        assert_eq!(scalars[0].name.as_deref(), Some("named"));
        assert!(scalars[0].capabilities.is_empty(), "a non-array is not one capability");
        assert!(scalars[0].bucket_id.is_none(), "a numeric bucket id is not a restriction");
        assert!(!format!("{:?}", scalars[0].capabilities).contains("readFiles"));
        assert!(!format!("{:?}", scalars[0].bucket_id).contains('3'));

        assert!(key_list_from_response(&json!({"keys": "not-a-list"})).is_empty());
        assert!(key_list_from_response(&json!({})).is_empty());
    }
}
