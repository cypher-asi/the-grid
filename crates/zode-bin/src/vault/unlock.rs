//! Unlocking a profile: open the vault, keep the derived session key (not
//! the password) and rebuild the machine key pair from the root key.

use std::path::Path;
use std::sync::Arc;

use zeroize::Zeroize;
use zid::{IdentityId, MachineId, MachineKeyCapabilities, NeuralKey};

use super::keys::run_keygen_thread;
use super::VaultPlaintext;
use crate::app::ZodeApp;
use crate::profile;
use crate::state::{AppPhase, DerivedMachineKey};

/// Identity verifying key and machine key pair derived at unlock.
struct UnlockedKeys {
    identity: zid::IdentityVerifyingKey,
    machine: zid::MachineKeyPair,
    certificate: zid::MachineCertificate,
}

fn derive_unlocked_keys(
    root_key: &Arc<NeuralKey>,
    plaintext: &VaultPlaintext,
    expected_did: &str,
) -> Result<UnlockedKeys, String> {
    let caps = MachineKeyCapabilities::from_bits(plaintext.capabilities).ok_or_else(|| {
        format!(
            "unknown stored machine capability bits: {:#x}",
            plaintext.capabilities
        )
    })?;
    let expected_did = expected_did.to_owned();
    let root_key = Arc::clone(root_key);
    let identity_id = IdentityId::new(plaintext.identity_id);
    let machine_id = MachineId::new(plaintext.machine_id);
    let epoch = plaintext.epoch;
    run_keygen_thread("vault-derive", move || {
        let signer = zid::derive_identity_signing_key(&root_key, identity_id)?;
        let identity = signer.verifying_key();
        super::keys::checked_did(&identity, &expected_did)?;
        let machine = zid::derive_machine_keypair(&root_key, identity_id, machine_id, epoch, caps)?;
        let certificate = zid::MachineCertificate::issue(
            &signer,
            identity_id,
            &machine.public_key(),
            machine_id,
            epoch,
            caps,
        )?;
        Ok::<_, zid::CryptoError>(UnlockedKeys {
            identity,
            machine,
            certificate,
        })
    })?
    .map_err(|e| e.to_string())
}

struct UnlockedProfile {
    did: String,
    root_key: Arc<NeuralKey>,
    keys: UnlockedKeys,
    node_key: grid_net::NodeKey,
}

fn prepare_unlock(
    base: &Path,
    profile_id: &str,
    plaintext: &mut VaultPlaintext,
    vault_key: &super::SessionVaultKey,
) -> Result<UnlockedProfile, String> {
    let did = profile::recorded_did(base, profile_id).map_err(|e| e.to_string())?;
    let root_key = Arc::new(NeuralKey::from_bytes(&plaintext.root_key));
    let keys = derive_unlocked_keys(&root_key, plaintext, &did)?;
    // Authentication and all key derivations precede the only migration write.
    let node_key = match plaintext.node_key_seed() {
        Some(seed) => super::keys::node_key_from_seed(seed)?,
        None => ensure_persisted_node_key(base, profile_id, vault_key, plaintext)?,
    };
    Ok(UnlockedProfile {
        did,
        root_key,
        keys,
        node_key,
    })
}

impl ZodeApp {
    pub(crate) fn attempt_unlock(&mut self, profile_id: &str) {
        let base = profile::base_dir();
        let result = profile::unlock_profile(&base, profile_id, &self.unlock_password);
        // The password is not kept: the session holds only the derived key.
        self.unlock_password.zeroize();

        let result = result
            .map_err(|e| e.to_string())
            .and_then(|(mut plaintext, vault_key)| {
                let unlocked = prepare_unlock(&base, profile_id, &mut plaintext, &vault_key)?;
                Ok((plaintext, vault_key, unlocked))
            });
        let (
            plaintext,
            vault_key,
            UnlockedProfile {
                did,
                root_key,
                keys,
                node_key,
            },
        ) = match result {
            Ok(opened) => opened,
            Err(e) => {
                self.unlock_error = Some(e.to_string());
                self.phase = AppPhase::Unlock {
                    profile_id: profile_id.to_string(),
                };
                self.unlock_focus_pending = true;
                return;
            }
        };

        self.unlock_error = None;
        self.active_profile_id = Some(profile_id.to_string());
        if let Ok(settings_path) = profile::settings_path_for_profile(&base, profile_id) {
            self.settings = crate::settings::Settings::load_from(&settings_path);
        }
        self.identity_state.identity_id = plaintext.identity_id;
        self.identity_state.shares.clear();

        self.identity_state.did = Some(did);
        self.identity_state.verifying_key = Some(keys.identity);
        let pk = keys.machine.public_key();
        self.identity_state.machine_keys = vec![DerivedMachineKey {
            machine_id: plaintext.machine_id,
            epoch: plaintext.epoch,
            capabilities: keys.machine.capabilities(),
            did: pk.did(),
            public_key: pk,
            certificate: keys.certificate,
            keypair: Arc::new(keys.machine),
        }];
        drop(plaintext);
        self.vault_session.root_key = Some(root_key);
        self.vault_session.vault_key = Some(vault_key);

        if let Ok(data_dir) = profile::data_dir_for_profile(&base, profile_id) {
            self.settings.data_dir = data_dir.to_string_lossy().to_string();
        }

        if self.zode.is_some() {
            self.phase = AppPhase::Running;
        } else {
            self.boot_zode_with_key(Some(node_key));
            self.phase = AppPhase::Revealing;
            self.reveal_start = None;
        }
    }
}

/// One-shot migration: generate a fresh node key, re-seal its seed into the
/// vault with the session key, and return it for this boot. Errors are
/// returned without booting or installing a partial session.
fn ensure_persisted_node_key(
    base: &Path,
    profile_id: &str,
    vault_key: &super::SessionVaultKey,
    plaintext: &mut VaultPlaintext,
) -> Result<grid_net::NodeKey, String> {
    let key = super::keys::generate_node_key()?;
    plaintext.node_key_seed = *key.seed();
    profile::update_vault(base, profile_id, plaintext, vault_key)
        .map_err(|e| format!("update vault: {e}"))?;
    tracing::info!(
        profile_id = %profile_id,
        "persisted freshly-generated node key into vault"
    );
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str = include_str!("../../../../tests/fixtures/pre-pin/vault-identity.txt");
    fn field(name: &str) -> &str {
        RECORD
            .lines()
            .filter_map(|line| line.split_once('='))
            .find(|(k, _)| *k == name)
            .unwrap()
            .1
    }

    fn fixture() -> VaultPlaintext {
        let hex: String =
            include_str!("../../../../tests/fixtures/pre-pin/vault-plaintext.cbor.hex")
                .split_whitespace()
                .collect();
        ciborium::from_reader(hex::decode(hex).unwrap().as_slice()).unwrap()
    }

    #[test]
    fn legacy_unlock_checks_identity_before_node_seed_migration() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let mut pt = fixture();
        assert!(pt.node_key_seed().is_none());
        let (sealed, key) = crate::vault::encrypt_vault_with_params(
            &pt,
            "fixture",
            crate::vault::KdfParams {
                m_cost_kib: 16,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .unwrap();
        let meta = profile::create_profile(
            base,
            profile::CreateProfileParams {
                name: "old".into(),
                peer_id: String::new(),
                did: field("identity_did").into(),
                sealed_vault: sealed.clone(),
            },
        )
        .unwrap();
        let path = base.join("profiles").join(&meta.id).join("vault.enc");
        pt.root_key[0] ^= 1;
        assert!(prepare_unlock(base, &meta.id, &mut pt, &key).is_err());
        pt.root_key[0] ^= 1;
        pt.capabilities ^= 1 << 31;
        assert!(prepare_unlock(base, &meta.id, &mut pt, &key).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), sealed);
        pt.capabilities ^= 1 << 31;
        let opened = prepare_unlock(base, &meta.id, &mut pt, &key).unwrap();
        assert_eq!(opened.did, field("identity_did"));
        assert_ne!(opened.did, opened.keys.identity.did());
        assert_eq!(
            opened.keys.machine.public_key().fingerprint_v2().to_did(),
            field("machine_did")
        );
        assert_ne!(std::fs::read(path).unwrap(), sealed);
    }

    #[test]
    fn recovery_checks_recorded_did_and_requires_grid_threshold() {
        let pt = fixture();
        let root = NeuralKey::from_bytes(&pt.root_key);
        let shares = || crate::vault::export_shares(&root).unwrap();
        let recover = |s, did| super::super::keys::recover_identity(s, pt.identity_id, did);
        assert!(recover(shares().into_iter().take(2).collect(), None).is_err());
        assert!(recover(shares(), Some(field("machine_did").into())).is_err());
        let old = recover(shares(), Some(field("identity_did").into())).unwrap();
        assert_eq!(old.did, field("identity_did"));
        let new = recover(shares(), None).unwrap();
        assert_eq!(new.did, new.verifying_key.did());
        assert_eq!(
            recover(shares(), Some(new.did.clone())).unwrap().did,
            new.did
        );
    }
}
