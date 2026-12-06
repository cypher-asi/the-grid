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
}

fn derive_unlocked_keys(
    root_key: &Arc<NeuralKey>,
    plaintext: &VaultPlaintext,
    caps: MachineKeyCapabilities,
) -> Result<UnlockedKeys, String> {
    let root_key = Arc::clone(root_key);
    let identity_id = IdentityId::new(plaintext.identity_id);
    let machine_id = MachineId::new(plaintext.machine_id);
    let epoch = plaintext.epoch;
    run_keygen_thread("vault-derive", move || {
        let identity = zid::derive_identity_signing_key(&root_key, identity_id)?.verifying_key();
        let machine = zid::derive_machine_keypair(&root_key, identity_id, machine_id, epoch, caps)?;
        Ok::<_, zid::CryptoError>(UnlockedKeys { identity, machine })
    })?
    .map_err(|e| e.to_string())
}

impl ZodeApp {
    pub(crate) fn attempt_unlock(&mut self, profile_id: &str) {
        let base = profile::base_dir();
        let result = profile::unlock_profile(&base, profile_id, &self.unlock_password);
        // The password is not kept: the session holds only the derived key.
        self.unlock_password.zeroize();

        let (mut plaintext, vault_key) = match result {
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

        // Migrate profiles saved with an empty or unparseable
        // `libp2p_keypair`: synthesise a fresh keypair, seal it back into
        // the vault, and use it for this boot so the peer id is stable.
        let libp2p_keypair =
            match grid_net::Keypair::from_protobuf_encoding(&plaintext.libp2p_keypair) {
                Ok(kp) => Some(kp),
                Err(_) => {
                    match ensure_persisted_libp2p_keypair(
                        &base,
                        profile_id,
                        &vault_key,
                        &mut plaintext,
                    ) {
                        Ok(kp) => Some(kp),
                        Err(e) => {
                            tracing::warn!(
                                "failed to persist libp2p keypair for profile {profile_id}: {e}"
                            );
                            None
                        }
                    }
                }
            };

        let root_key = Arc::new(NeuralKey::from_bytes(plaintext.root_key));
        let caps = MachineKeyCapabilities::from_bits_truncate(plaintext.capabilities);
        match derive_unlocked_keys(&root_key, &plaintext, caps) {
            Ok(keys) => {
                self.identity_state.did = Some(keys.identity.did());
                self.identity_state.verifying_key = Some(keys.identity);
                let pk = keys.machine.public_key();
                let did = pk.did();
                self.identity_state.machine_keys.push(DerivedMachineKey {
                    machine_id: plaintext.machine_id,
                    epoch: plaintext.epoch,
                    capabilities: caps,
                    did,
                    public_key: pk,
                    keypair: Arc::new(keys.machine),
                });
            }
            Err(e) => tracing::warn!("vault key derivation failed: {e}"),
        }
        drop(plaintext);
        self.vault_session.root_key = Some(root_key);
        self.vault_session.vault_key = Some(vault_key);

        if let Ok(data_dir) = profile::data_dir_for_profile(&base, profile_id) {
            self.settings.data_dir = data_dir.to_string_lossy().to_string();
        }

        if self.zode.is_some() {
            self.phase = AppPhase::Running;
        } else {
            if let Some(kp) = libp2p_keypair {
                self.boot_zode_with_keypair(Some(kp));
            } else {
                self.boot_zode();
            }
            self.phase = AppPhase::Revealing;
            self.reveal_start = None;
        }
    }
}

/// One-shot migration: synthesise a fresh libp2p keypair, re-seal it into
/// the vault with the session key, and return it for this boot. Errors are
/// returned so the caller can log and fall back to a random keypair.
fn ensure_persisted_libp2p_keypair(
    base: &Path,
    profile_id: &str,
    vault_key: &super::SessionVaultKey,
    plaintext: &mut VaultPlaintext,
) -> Result<grid_net::Keypair, String> {
    let kp = grid_net::Keypair::generate_ed25519();
    let bytes = kp
        .to_protobuf_encoding()
        .map_err(|e| format!("encode keypair: {e}"))?;
    plaintext.libp2p_keypair = bytes;
    profile::update_vault(base, profile_id, plaintext, vault_key)
        .map_err(|e| format!("update vault: {e}"))?;
    tracing::info!(
        profile_id = %profile_id,
        "persisted freshly-generated libp2p keypair into vault"
    );
    Ok(kp)
}
