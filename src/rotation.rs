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
        fail_mgmt: bool,
        written: Mutex<Option<(String, String, String, bool)>>,
    }

    struct FakeProv {
        listed: Vec<KeyInfo>,
        fail_revoke: bool,
        seen: Mutex<Vec<&'static str>>,
        revoked_id: Mutex<Option<String>>,
        like: Mutex<Option<Option<KeyInfo>>>,
        create_saw_mgmt: Mutex<bool>,
    }

    #[async_trait]
    impl SecretStore for MemStore {
        async fn read(
            &self,
            vault: &str,
            item: &str,
            field_key_id: &str,
            field_secret: &str,
        ) -> Result<Credential> {
            assert_eq!(vault, "Personal");
            if item == "mgmt" {
                assert_eq!(field_key_id, "mgmtKey");
                assert_eq!(field_secret, "mgmtSecret");
                if self.fail_mgmt {
                    return Err(anyhow::anyhow!("locked"));
                }
                return Ok(self.mgmt.clone());
            }
            assert_eq!(item, "svc");
            assert_eq!(field_key_id, "svcKey");
            assert_eq!(field_secret, "svcSecret");
            self.service.clone().ok_or_else(|| anyhow::anyhow!("service item missing"))
        }

        async fn write(
            &self,
            vault: &str,
            item: &str,
            _field_key_id: &str,
            _field_secret: &str,
            cred: &Credential,
            keep_previous: bool,
        ) -> Result<()> {
            assert_eq!(vault, "Personal");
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
            assert_eq!(mgmt.key_id, "mgmt-id");
            assert_eq!(mgmt.secret, "mgmt-secret-DO-NOT-LEAK");
            Ok(self.listed.clone())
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
            assert!(name.starts_with("cust-prefix-"), "{name}");
            assert!(!name.contains("DO-NOT-LEAK"), "{name}");
            assert!(!name.contains("deleteFiles"), "{name}");
            assert!(!name.contains("readFiles"), "{name}");
            *self.create_saw_mgmt.lock().unwrap() = true;
            *self.like.lock().unwrap() = Some(like.cloned());
            Ok(Credential::new("new-key", "new-secret-DO-NOT-LEAK"))
        }

        async fn verify_key(&self, cred: &Credential) -> Result<()> {
            self.seen.lock().unwrap().push("verify");
            assert_eq!(cred.key_id, "new-key");
            assert_eq!(cred.secret, "new-secret-DO-NOT-LEAK");
            Ok(())
        }

        async fn revoke_key(&self, mgmt: &Credential, key_id: &str) -> Result<()> {
            self.seen.lock().unwrap().push("revoke");
            assert_eq!(mgmt.secret, "mgmt-secret-DO-NOT-LEAK");
            *self.revoked_id.lock().unwrap() = Some(key_id.to_string());
            if self.fail_revoke {
                return Err(anyhow::anyhow!("provider refused"));
            }
            Ok(())
        }
    }

    fn harness(service: Option<Credential>, listed: Vec<KeyInfo>) -> (Target, MemStore, FakeProv) {
        let store = MemStore {
            mgmt: Credential::new("mgmt-id", "mgmt-secret-DO-NOT-LEAK"),
            service,
            fail_mgmt: false,
            written: Mutex::new(None),
        };
        let prov = FakeProv {
            listed,
            fail_revoke: false,
            seen: Mutex::new(Vec::new()),
            revoked_id: Mutex::new(None),
            like: Mutex::new(None),
            create_saw_mgmt: Mutex::new(false),
        };
        (target(), store, prov)
    }

    fn assert_no_secret(msg: &str) {
        assert!(!msg.contains("new-secret-DO-NOT-LEAK"), "{msg}");
        assert!(!msg.contains("old-secret-DO-NOT-LEAK"), "{msg}");
        assert!(!msg.contains("mgmt-secret-DO-NOT-LEAK"), "{msg}");
    }

    fn sibling() -> KeyInfo {
        KeyInfo {
            key_id: "other-key".into(),
            name: Some("wider".into()),
            capabilities: vec!["deleteFiles".into()],
            bucket_id: Some("wide-open".into()),
        }
    }

    #[tokio::test]
    async fn management_read_failure_does_not_mint() {
        // No management credential means no authority to mint or revoke.
        let (t, mut store, prov) = harness(
            Some(Credential::new("old-key", "old-secret-DO-NOT-LEAK")),
            vec![sibling()],
        );
        store.fail_mgmt = true;
        let err = rotate_with(&t, &store, &Options { dry_run: false, revoke: true }, &prov)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("reading management credential"), "{msg}");
        assert!(msg.contains("locked"), "{msg}");
        assert_no_secret(&msg);
        assert!(store.written.lock().unwrap().is_none());
        assert!(prov.seen.lock().unwrap().is_empty());
        assert!(prov.revoked_id.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn unmatched_current_key_does_not_copy_a_sibling_scope() {
        // The live key is not in the provider's list. A different key's
        // capabilities must not become the template for the new key.
        let (t, store, prov) = harness(
            Some(Credential::new("old-key", "old-secret-DO-NOT-LEAK")),
            vec![sibling()],
        );
        let out = rotate_with(&t, &store, &Options { dry_run: false, revoke: true }, &prov)
            .await
            .unwrap();
        assert_eq!(out.new_key_id, "new-key");
        assert_eq!(out.old_key_id.as_deref(), Some("old-key"));
        assert!(out.revoked_old);
        assert!(!out.dry_run);
        assert!(out.sealed_recipe.is_none());
        let copied = prov.like.lock().unwrap().clone();
        match copied {
            Some(None) => {}
            other => panic!("expected create_key(..., None), got {other:?}"),
        }
        assert_eq!(prov.revoked_id.lock().unwrap().as_deref(), Some("old-key"));
        assert_eq!(
            prov.seen.lock().unwrap().as_slice(),
            ["list", "create", "verify", "revoke"]
        );
        let written = store.written.lock().unwrap().clone().unwrap();
        assert_eq!(written.0, "svc");
        assert_ne!(written.0, "mgmt");
        assert_eq!(written.1, "new-key");
        assert_eq!(written.2, "new-secret-DO-NOT-LEAK");
        assert!(written.3);
        assert!(*prov.create_saw_mgmt.lock().unwrap());
    }

    #[tokio::test]
    async fn revoke_failure_keeps_the_stored_new_key() {
        // Step 6 failing must not roll back the write. The new key is the
        // one the operator can use; the error names the revoke, not the secret.
        let (t, store, mut prov) = harness(
            Some(Credential::new("old-key", "old-secret-DO-NOT-LEAK")),
            vec![KeyInfo {
                key_id: "old-key".into(),
                name: None,
                capabilities: vec!["readFiles".into()],
                bucket_id: Some("bucket-tight".into()),
            }],
        );
        prov.fail_revoke = true;
        let err = rotate_with(&t, &store, &Options { dry_run: false, revoke: true }, &prov)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("revoking old key"), "{msg}");
        assert!(msg.contains("provider refused"), "{msg}");
        assert_no_secret(&msg);
        assert!(!msg.contains("readFiles"), "{msg}");
        assert!(!msg.contains("bucket-tight"), "{msg}");
        assert_eq!(prov.revoked_id.lock().unwrap().as_deref(), Some("old-key"));
        assert_eq!(
            prov.seen.lock().unwrap().as_slice(),
            ["list", "create", "verify", "revoke"]
        );
        let written = store.written.lock().unwrap().clone().unwrap();
        assert_eq!(written.0, "svc");
        assert_eq!(written.1, "new-key");
        assert_eq!(written.2, "new-secret-DO-NOT-LEAK");
        assert!(written.3);
        let copied = prov.like.lock().unwrap().clone();
        match copied {
            Some(Some(info)) => {
                assert_eq!(info.key_id, "old-key");
                assert_eq!(info.capabilities, vec!["readFiles".to_string()]);
                assert_eq!(info.bucket_id.as_deref(), Some("bucket-tight"));
            }
            other => panic!("expected the matching scope, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bad_recipe_recipient_does_not_revoke() {
        // Sealing happens after the new key is stored and before revoke.
        // A bad recipient must fail closed without deleting the old key,
        // and the error must not echo the recipe or the secrets.
        let (mut t, store, prov) = harness(
            Some(Credential::new("old-key", "old-secret-DO-NOT-LEAK")),
            vec![KeyInfo {
                key_id: "old-key".into(),
                name: None,
                capabilities: vec!["readFiles".into()],
                bucket_id: Some("bucket-tight".into()),
            }],
        );
        t.recipe_recipient = Some("not-an-age-recipient".into());
        t.console_url = Some("https://console.example/keys".into());
        let err = rotate_with(&t, &store, &Options { dry_run: false, revoke: true }, &prov)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("sealing recreation recipe"), "{msg}");
        assert_no_secret(&msg);
        assert!(!msg.contains("readFiles"), "{msg}");
        assert!(!msg.contains("bucket-tight"), "{msg}");
        assert!(!msg.contains("bucketId:"), "{msg}");
        assert!(!msg.contains("https://console.example/keys"), "{msg}");
        assert!(!msg.contains("op://Personal/svc"), "{msg}");
        assert!(prov.revoked_id.lock().unwrap().is_none());
        assert_eq!(prov.seen.lock().unwrap().as_slice(), ["list", "create", "verify"]);
        let written = store.written.lock().unwrap().clone().unwrap();
        assert_eq!(written.0, "svc");
        assert_eq!(written.2, "new-secret-DO-NOT-LEAK");
        assert!(written.3);
    }
}
