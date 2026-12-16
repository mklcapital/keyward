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
        service: Option<Credential>,
        fail_write: bool,
        written: Mutex<Option<(String, String, String, bool)>>,
    }

    struct FakeProv {
        seen: Mutex<Vec<&'static str>>,
        revoked_id: Mutex<Option<String>>,
        like_some: Mutex<Option<bool>>,
    }

    #[async_trait]
    impl SecretStore for MemStore {
        async fn read(
            &self,
            _vault: &str,
            item: &str,
            _field_key_id: &str,
            _field_secret: &str,
        ) -> Result<Credential> {
            if item == "mgmt" {
                return Ok(self.mgmt.clone());
            }
            self.service
                .clone()
                .ok_or_else(|| anyhow::anyhow!("service item missing"))
        }

        async fn write(
            &self,
            _vault: &str,
            item: &str,
            _field_key_id: &str,
            _field_secret: &str,
            cred: &Credential,
            keep_previous: bool,
        ) -> Result<()> {
            if self.fail_write {
                return Err(anyhow::anyhow!("disk full"));
            }
            *self.written.lock().unwrap() =
                Some((item.to_string(), cred.key_id.clone(), cred.secret.clone(), keep_previous));
            Ok(())
        }
    }

    #[async_trait]
    impl Provider for FakeProv {
        fn id(&self) -> &'static str {
            "fake"
        }

        async fn list_keys(&self, mgmt: &Credential) -> Result<Vec<KeyInfo>> {
            self.seen.lock().unwrap().push("list");
            assert_eq!(mgmt.secret, "mgmt-secret-DO-NOT-LEAK");
            Ok(Vec::new())
        }

        async fn create_key(
            &self,
            mgmt: &Credential,
            name: &str,
            like: Option<&KeyInfo>,
        ) -> Result<Credential> {
            self.seen.lock().unwrap().push("create");
            assert_eq!(mgmt.key_id, "mgmt-id");
            assert_eq!(mgmt.secret, "mgmt-secret-DO-NOT-LEAK");
            assert!(!name.contains("DO-NOT-LEAK"));
            *self.like_some.lock().unwrap() = Some(like.is_some());
            Ok(Credential::new("new-key", "new-secret-DO-NOT-LEAK"))
        }

        async fn verify_key(&self, cred: &Credential) -> Result<()> {
            self.seen.lock().unwrap().push("verify");
            assert_eq!(cred.secret, "new-secret-DO-NOT-LEAK");
            Ok(())
        }

        async fn revoke_key(&self, mgmt: &Credential, key_id: &str) -> Result<()> {
            self.seen.lock().unwrap().push("revoke");
            assert_eq!(mgmt.secret, "mgmt-secret-DO-NOT-LEAK");
            *self.revoked_id.lock().unwrap() = Some(key_id.to_string());
            Ok(())
        }
    }

    fn harness(service: Option<Credential>, fail_write: bool) -> (Target, MemStore, FakeProv) {
        let store = MemStore {
            mgmt: Credential::new("mgmt-id", "mgmt-secret-DO-NOT-LEAK"),
            service,
            fail_write,
            written: Mutex::new(None),
        };
        let prov = FakeProv {
            seen: Mutex::new(Vec::new()),
            revoked_id: Mutex::new(None),
            like_some: Mutex::new(None),
        };
        (target(), store, prov)
    }

    fn assert_no_secret(msg: &str) {
        assert!(!msg.contains("new-secret-DO-NOT-LEAK"), "{msg}");
        assert!(!msg.contains("old-secret-DO-NOT-LEAK"), "{msg}");
        assert!(!msg.contains("mgmt-secret-DO-NOT-LEAK"), "{msg}");
    }

    #[tokio::test]
    async fn write_failure_does_not_revoke_the_live_key() {
        // The new key is already minted, but it is not stored. Revoke must
        // not run: the live credential is still the only one the operator has.
        let (t, store, prov) = harness(
            Some(Credential::new("old-key", "old-secret-DO-NOT-LEAK")),
            true,
        );
        let err = rotate_with(&t, &store, &Options { dry_run: false, revoke: true }, &prov)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("writing new key"), "{msg}");
        assert!(msg.contains("disk full"), "{msg}");
        assert_no_secret(&msg);
        assert!(store.written.lock().unwrap().is_none());
        assert!(prov.revoked_id.lock().unwrap().is_none());
        assert_eq!(prov.seen.lock().unwrap().as_slice(), ["list", "create", "verify"]);
    }

    #[tokio::test]
    async fn missing_service_item_mints_without_listing_or_revoking() {
        // First rotation: there is no service credential to copy or revoke.
        // Listing would invent a scope, and revoke has no old id to target.
        let (t, store, prov) = harness(None, false);
        let out = rotate_with(&t, &store, &Options { dry_run: false, revoke: true }, &prov)
            .await
            .unwrap();
        assert_eq!(out.new_key_id, "new-key");
        assert_eq!(out.old_key_id, None);
        assert!(!out.revoked_old);
        assert!(!out.dry_run);
        assert_eq!(*prov.like_some.lock().unwrap(), Some(false));
        assert!(prov.revoked_id.lock().unwrap().is_none());
        assert_eq!(prov.seen.lock().unwrap().as_slice(), ["create", "verify"]);
        let written = store.written.lock().unwrap().clone().unwrap();
        assert_eq!(written.0, "svc");
        assert_ne!(written.0, "mgmt");
        assert_eq!(written.1, "new-key");
        assert_eq!(written.2, "new-secret-DO-NOT-LEAK");
        assert!(written.3);
    }
}
