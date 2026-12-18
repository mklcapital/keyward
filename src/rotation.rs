//! The rotation orchestrator — the safety-critical core.
//!
//! Order is chosen so the system is never without a working credential:
//!   1. read management credential (least-privilege key manager)
//!   2. read current service credential; find its scope
//!   3. mint a NEW key matching that scope
//!   4. VERIFY the new key works
//!   5. store the new key (old kept as `previous_*` for rollback)
//!   6. only now revoke the old key
//! If any step before (6) fails, nothing has been broken. If (6) fails, the new
//! key is already live and stored — safe, with a stale old key to clean up.
use crate::config::Target;
use crate::crypto::{Envelope, RecreationRecipe};
use crate::model::{KeyInfo, RotationOutcome};
use crate::provider;
use crate::store::SecretStore;
use anyhow::{Context, Result};

/// Build the (plaintext) recreation recipe for a freshly minted key, from the
/// target config and the scope discovered on the old key. Contains no secret.
fn build_recipe(t: &Target, like: Option<&KeyInfo>) -> RecreationRecipe {
    let mut restrictions = Vec::new();
    if let Some(b) = like.and_then(|k| k.bucket_id.as_ref()) {
        restrictions.push(format!("bucketId:{b}"));
    }
    RecreationRecipe {
        provider: t.provider.clone(),
        console_url: t.console_url.clone(),
        login_reference: Some(format!("op://{}/{}", t.vault, t.item)),
        capabilities: like.map(|k| k.capabilities.clone()).unwrap_or_default(),
        resource_restrictions: restrictions,
        notes: None,
    }
}

pub struct Options {
    pub dry_run: bool,
    pub revoke: bool,
}

pub async fn rotate(t: &Target, store: &dyn SecretStore, opts: &Options) -> Result<RotationOutcome> {
    let prov = provider::get(&t.provider)?;
    rotate_with(t, store, opts, prov.as_ref()).await
}

/// Same flow as [`rotate`], with the provider injected so tests can stop the
/// pipeline after mint or skip revoke without a live cloud account. Production
/// always resolves the provider from the target name via [`rotate`].
async fn rotate_with(
    t: &Target,
    store: &dyn SecretStore,
    opts: &Options,
    prov: &dyn provider::Provider,
) -> Result<RotationOutcome> {
    let mgmt = store
        .read(&t.vault, &t.management_item, &t.mgmt_field_key_id, &t.mgmt_field_secret)
        .await
        .context("reading management credential from store")?;

    let current = store
        .read(&t.vault, &t.item, &t.field_key_id, &t.field_secret)
        .await
        .ok();
    let old_key_id = current.as_ref().map(|c| c.key_id.clone());

    // Preserve scope: find the old key's capabilities so the replacement is no broader.
    let like = if let Some(cur) = &current {
        prov.list_keys(&mgmt)
            .await
            .ok()
            .and_then(|ks| ks.into_iter().find(|k| k.key_id == cur.key_id))
    } else {
        None
    };

    if opts.dry_run {
        return Ok(RotationOutcome {
            target: t.name.clone(),
            provider: t.provider.clone(),
            new_key_id: "(dry-run)".into(),
            old_key_id,
            revoked_old: false,
            dry_run: true,
            sealed_recipe: None,
        });
    }

    let name = format!("{}-{}", t.key_name_prefix, chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    let new = prov.create_key(&mgmt, &name, like.as_ref()).await.context("minting new key")?;
    prov.verify_key(&new).await.context("verifying new key before use")?;
    store
        .write(&t.vault, &t.item, &t.field_key_id, &t.field_secret, &new, true)
        .await
        .context("writing new key to store")?;

    // Seal a zero-knowledge recreation recipe if the target opted in. This never
    // contains the secret — only how to re-mint an identical key — and is encrypted
    // so even the store (or a SaaS control plane) can't read it.
    let sealed_recipe = match &t.recipe_recipient {
        Some(recipient) => {
            let recipe = build_recipe(t, like.as_ref());
            let env = Envelope::seal_json_to_recipient(
                format!("{}/recipe", t.name),
                recipient,
                &recipe,
            )
            .context("sealing recreation recipe")?;
            Some(env)
        }
        None => None,
    };

    let mut revoked_old = false;
    if opts.revoke {
        if let Some(oid) = &old_key_id {
            prov.revoke_key(&mgmt, oid).await.context("revoking old key")?;
            revoked_old = true;
        }
    }

    Ok(RotationOutcome {
        target: t.name.clone(),
        provider: t.provider.clone(),
        new_key_id: new.key_id,
        old_key_id,
        revoked_old,
        dry_run: false,
        sealed_recipe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Credential;
    use crate::provider::Provider;
    use async_trait::async_trait;
    use std::sync::Mutex;

    fn target() -> Target {
        Target {
            name: "b2-service".into(),
            provider: "backblaze".into(),
            vault: "Personal".into(),
            item: "svc".into(),
            field_key_id: "svcKey".into(),
            field_secret: "svcSecret".into(),
            management_item: "mgmt".into(),
            mgmt_field_key_id: "mgmtKey".into(),
            mgmt_field_secret: "mgmtSecret".into(),
            key_name_prefix: "cust-prefix".into(),
            schedule: None,
            recipe_recipient: None,
            console_url: None,
        }
    }

    struct MemStore {
        mgmt: Credential,
        service: Credential,
        written: Mutex<Option<String>>,
    }

    struct FailMint {
        seen: Mutex<Vec<&'static str>>,
    }

    #[async_trait]
    impl SecretStore for MemStore {
        async fn read(
            &self,
            vault: &str,
            item: &str,
            _field_key_id: &str,
            _field_secret: &str,
        ) -> Result<Credential> {
            assert_eq!(vault, "Personal");
            if item == "mgmt" {
                return Ok(self.mgmt.clone());
            }
            assert_eq!(item, "svc");
            Ok(self.service.clone())
        }

        async fn write(
            &self,
            _vault: &str,
            item: &str,
            _field_key_id: &str,
            _field_secret: &str,
            cred: &Credential,
            _keep_previous: bool,
        ) -> Result<()> {
            *self.written.lock().unwrap() = Some(format!("{item}:{}", cred.secret));
            Ok(())
        }
    }

    #[async_trait]
    impl Provider for FailMint {
        fn id(&self) -> &'static str {
            "fake"
        }

        async fn list_keys(&self, mgmt: &Credential) -> Result<Vec<KeyInfo>> {
            self.seen.lock().unwrap().push("list");
            assert_eq!(mgmt.secret, "mgmt-secret-DO-NOT-LEAK");
            Ok(vec![KeyInfo {
                key_id: "old-key".into(),
                name: None,
                capabilities: vec!["readFiles".into()],
                bucket_id: Some("bucket-tight".into()),
            }])
        }

        async fn create_key(
            &self,
            mgmt: &Credential,
            name: &str,
            like: Option<&KeyInfo>,
        ) -> Result<Credential> {
            self.seen.lock().unwrap().push("create");
            assert_eq!(mgmt.secret, "mgmt-secret-DO-NOT-LEAK");
            assert!(name.starts_with("cust-prefix-"), "{name}");
            assert!(!name.contains("DO-NOT-LEAK"), "{name}");
            assert!(!name.contains("readFiles"), "{name}");
            let like = like.expect("mint must be asked to copy the current key's scope");
            assert_eq!(like.key_id, "old-key");
            assert_eq!(like.capabilities, vec!["readFiles".to_string()]);
            assert_eq!(like.bucket_id.as_deref(), Some("bucket-tight"));
            Err(anyhow::anyhow!("provider refused to mint"))
        }

        async fn verify_key(&self, _cred: &Credential) -> Result<()> {
            self.seen.lock().unwrap().push("verify");
            Err(anyhow::anyhow!("verify must not run"))
        }

        async fn revoke_key(&self, _mgmt: &Credential, _key_id: &str) -> Result<()> {
            self.seen.lock().unwrap().push("revoke");
            Err(anyhow::anyhow!("revoke must not run"))
        }
    }

    #[tokio::test]
    async fn mint_failure_does_not_store_or_revoke() {
        // A failed create is before verify, store, and revoke. The old key
        // stays, nothing is written, and the error does not carry secrets
        // or the scope that was about to be copied.
        let store = MemStore {
            mgmt: Credential::new("mgmt-id", "mgmt-secret-DO-NOT-LEAK"),
            service: Credential::new("old-key", "old-secret-DO-NOT-LEAK"),
            written: Mutex::new(None),
        };
        let prov = FailMint { seen: Mutex::new(Vec::new()) };
        let err = rotate_with(
            &target(),
            &store,
            &Options { dry_run: false, revoke: true },
            &prov,
        )
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("minting new key"), "{msg}");
        assert!(msg.contains("provider refused to mint"), "{msg}");
        assert!(!msg.contains("new-secret-DO-NOT-LEAK"), "{msg}");
        assert!(!msg.contains("old-secret-DO-NOT-LEAK"), "{msg}");
        assert!(!msg.contains("mgmt-secret-DO-NOT-LEAK"), "{msg}");
        assert!(!msg.contains("readFiles"), "{msg}");
        assert!(!msg.contains("bucket-tight"), "{msg}");
        assert!(!msg.contains("verifying new key"), "{msg}");
        assert!(!msg.contains("writing new key"), "{msg}");
        assert!(!msg.contains("revoking old key"), "{msg}");
        assert!(store.written.lock().unwrap().is_none());
        assert_eq!(prov.seen.lock().unwrap().as_slice(), ["list", "create"]);
    }
}
