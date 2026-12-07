use std::sync::Arc;

use eframe::egui;
use zeroize::Zeroize;
use zid::{MachineKeyCapabilities, ShamirShare};

use crate::app::ZodeApp;
use crate::components::tokens::{font_size, spacing};
use crate::components::{
    action_button, card_frame, colors, copy_button, danger_button, editable_list, error_label,
    field_label, form_grid, hint_label, info_grid, kv_row, kv_row_copyable, link_button, section,
    status_label, std_button, text_input_password, warn_label,
};
use crate::helpers::shorten_id;
use crate::profile;
use crate::state::DerivedMachineKey;
use crate::vault::{self, keys::LoadedIdentity, SHARE_COUNT, SHARE_THRESHOLD};

pub(crate) fn render_identity(app: &mut ZodeApp, ui: &mut egui::Ui) {
    let has_identity = app.vault_session.root_key.is_some();

    if app.identity_state.recovery_mode {
        render_recovery(app, ui);
    } else if has_identity {
        render_identity_info(app, ui);
        ui.add_space(spacing::SM);
        if app.identity_state.pending_save {
            render_save_profile(app, ui);
        } else if app.active_profile_id.is_some() {
            render_profile_panel(app, ui);
        }
        ui.add_space(spacing::SM);
        render_machine_keys(app, ui);
    } else {
        render_no_identity(app, ui);
    }

    if let Some(ref err) = app.identity_state.error.clone() {
        ui.add_space(spacing::SM);
        error_label(ui, err);
    }
}

fn render_no_identity(app: &mut ZodeApp, ui: &mut egui::Ui) {
    section(ui, "NEURAL KEY", |ui| {
        hint_label(
            ui,
            "No identity loaded. Generate a new Neural Key or recover from existing shards.",
        );
        ui.add_space(spacing::LG);

        ui.horizontal(|ui| {
            if action_button(ui, "Generate Neural Key") {
                generate_new_identity(app);
            }
            ui.add_space(spacing::MD);
            if action_button(ui, "Recover from Shards") {
                app.identity_state.recovery_mode = true;
                app.identity_state.error = None;
            }
        });
    });
}

fn random_id() -> Result<[u8; 16], String> {
    let mut id = [0; 16];
    rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut id)
        .map_err(|e| format!("OS randomness unavailable: {e}"))?;
    Ok(id)
}

pub(crate) fn generate_new_identity(app: &mut ZodeApp) {
    let identity_id = match random_id() {
        Ok(id) => id,
        Err(e) => {
            app.identity_state.error = Some(e);
            return;
        }
    };
    match vault::keys::generate_identity(identity_id) {
        Ok(loaded) => install_identity(app, identity_id, loaded),
        Err(e) => app.identity_state.error = Some(format!("Generation failed: {e}")),
    }
}

/// Make `loaded` the current identity. Only the root key is kept; shares
/// are produced on demand by [`toggle_share_export`].
fn install_identity(app: &mut ZodeApp, identity_id: [u8; 16], loaded: LoadedIdentity) {
    app.vault_session.root_key = Some(loaded.root_key);
    app.identity_state.shares.clear();
    app.identity_state.show_shares = false;
    app.identity_state.threshold = SHARE_THRESHOLD;
    app.identity_state.identity_id = identity_id;
    app.identity_state.machine_keys.clear();
    app.identity_state.did = Some(loaded.did);
    app.identity_state.verifying_key = Some(loaded.verifying_key);
    app.identity_state.error = None;
    auto_derive_machine_key(app);
}

/// Export: split the root key into a fresh set of shares and keep them in
/// memory for display only (never persisted). Calling again hides and
/// drops them (shares zeroize on drop).
pub(crate) fn toggle_share_export(app: &mut ZodeApp) {
    if !app.identity_state.shares.is_empty() {
        app.identity_state.shares.clear();
        app.identity_state.show_shares = false;
        return;
    }
    let Some(root_key) = app.vault_session.root_key.as_ref() else {
        app.identity_state.error = Some("No identity loaded.".into());
        return;
    };
    match vault::export_shares(root_key) {
        Ok(shares) => {
            app.identity_state.shares = shares;
            app.identity_state.error = None;
        }
        Err(e) => app.identity_state.error = Some(format!("Share export failed: {e}")),
    }
}

/// Warning shown next to exported shares.
pub(crate) const EXPORT_WARNING: &str = "Store these shares in separate secure locations. \
     Each export is a new, independent set: never mix shares from different exports.";

fn render_identity_info(app: &mut ZodeApp, ui: &mut egui::Ui) {
    section(ui, "IDENTITY", |ui| {
        info_grid(ui, "identity_info_grid", |ui| {
            if let Some(ref did) = app.identity_state.did {
                field_label(ui, "DID");
                ui.horizontal(|ui| {
                    ui.monospace(shorten_id(did, 16, 8));
                    copy_button(ui, did);
                });
                ui.end_row();
            }

            kv_row(
                ui,
                "Threshold",
                &format!("{SHARE_THRESHOLD} of {SHARE_COUNT}"),
            );
        });

        ui.add_space(spacing::MD);

        ui.horizontal(|ui| {
            let exported = !app.identity_state.shares.is_empty();
            if std_button(
                ui,
                if exported {
                    "Hide Shares"
                } else {
                    "Export Shares"
                },
            ) {
                toggle_share_export(app);
            }
            ui.add_space(spacing::MD);
            if std_button(ui, "Clear Identity") {
                app.identity_state = Default::default();
                app.vault_session.root_key = None;
            }
        });

        if !app.identity_state.shares.is_empty() {
            ui.add_space(spacing::MD);
            warn_label(ui, EXPORT_WARNING);
            ui.add_space(spacing::SM);
            for share in &app.identity_state.shares {
                let hex = share.to_hex();
                ui.horizontal(|ui| {
                    ui.monospace(
                        egui::RichText::new(format!(
                            "Share {}: {}...",
                            share.index(),
                            &hex[..hex.len().min(24)]
                        ))
                        .weak(),
                    );
                    copy_button(ui, &hex);
                });
            }
        }
    });
}

pub(crate) fn recovery_hint(app: &ZodeApp, ui: &mut egui::Ui) {
    if app.active_profile_id.is_some() || app.identity_state.did.is_some() {
        hint_label(ui, "Enter at least three shares from the same backup. Recovery must match the recorded DID.");
    } else {
        warn_label(ui, "No DID is recorded. Importing three or more shares from the same backup creates a NEW identity, not your previous DID. Mixed or damaged shares cannot be authenticated.");
    }
}

fn render_recovery(app: &mut ZodeApp, ui: &mut egui::Ui) {
    section(ui, "RECOVER IDENTITY", |ui| {
        recovery_hint(app, ui);
        ui.add_space(spacing::MD);

        editable_list(
            ui,
            &mut app.identity_state.recovery_inputs,
            &mut app.identity_state.recovery_input,
            0.0,
        );

        ui.add_space(spacing::MD);

        ui.horizontal(|ui| {
            if action_button(ui, "Recover") {
                attempt_recovery(app);
            }
            ui.add_space(spacing::MD);
            if std_button(ui, "Cancel") {
                app.identity_state.recovery_mode = false;
                clear_recovery_inputs(app);
                app.identity_state.error = None;
            }
        });
    });
}

/// Combine the entered shares into the root key; the shares themselves
/// are discarded (and the inputs zeroized) once the key is recovered.
pub(crate) fn attempt_recovery(app: &mut ZodeApp) {
    let parsed: Result<Vec<ShamirShare>, _> = app
        .identity_state
        .recovery_inputs
        .iter()
        .map(|h| ShamirShare::from_hex(h.trim()))
        .collect();

    let shares = match parsed {
        Ok(s) => s,
        Err(e) => {
            app.identity_state.error = Some(format!("Invalid share: {e}"));
            return;
        }
    };

    if shares.is_empty() {
        app.identity_state.error = Some("Enter at least one share.".into());
        return;
    }

    let expected_did = if let Some(profile_id) = &app.active_profile_id {
        match profile::recorded_did(&profile::base_dir(), profile_id) {
            Ok(did) => Some(did),
            Err(e) => {
                app.identity_state.error = Some(e.to_string());
                return;
            }
        }
    } else {
        app.identity_state.did.clone()
    };
    let identity_id = if expected_did.is_some() {
        app.identity_state.identity_id
    } else {
        match random_id() {
            Ok(id) => id,
            Err(e) => {
                app.identity_state.error = Some(e);
                return;
            }
        }
    };

    match vault::keys::recover_identity(shares, identity_id, expected_did) {
        Ok(loaded) => {
            clear_recovery_inputs(app);
            app.identity_state.recovery_mode = false;
            install_identity(app, identity_id, loaded);
        }
        Err(e) => {
            app.identity_state.error = Some(format!("Recovery failed: {e}"));
        }
    }
}

/// Zeroize and clear the typed recovery shares.
pub(crate) fn clear_recovery_inputs(app: &mut ZodeApp) {
    for input in &mut app.identity_state.recovery_inputs {
        input.zeroize();
    }
    app.identity_state.recovery_inputs.clear();
    app.identity_state.recovery_input.zeroize();
}

fn render_machine_keys(app: &mut ZodeApp, ui: &mut egui::Ui) {
    section(ui, "MACHINE KEYS", |ui| {
        if app.identity_state.machine_keys.is_empty() {
            hint_label(ui, "No machine keys yet.");
            ui.add_space(spacing::MD);
            if action_button(ui, "Derive Machine Key") {
                auto_derive_machine_key(app);
            }
        } else {
            for mk in &app.identity_state.machine_keys {
                card_frame().show(ui, |ui| {
                    info_grid(ui, &format!("mk_{}", mk.did), |ui| {
                        kv_row_copyable(ui, "DID", &mk.did);
                        kv_row(ui, "Epoch", &mk.epoch.to_string());
                        kv_row(ui, "Caps", &format!("{:?}", mk.capabilities));
                    });
                });
                ui.add_space(spacing::SM);
            }

            if std_button(ui, "Derive Additional Key") {
                auto_derive_machine_key(app);
            }
        }
    });
}

fn auto_derive_machine_key(app: &mut ZodeApp) {
    let machine_id_bytes = match random_id() {
        Ok(id) => id,
        Err(e) => {
            app.identity_state.error = Some(e);
            return;
        }
    };

    let caps = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT;
    let epoch = (app.identity_state.machine_keys.len() as u64) + 1;

    let Some(root_key) = app.vault_session.root_key.as_ref() else {
        app.identity_state.error = Some("No identity loaded.".into());
        return;
    };
    let result = vault::keys::derive_machine_key(
        root_key,
        app.identity_state.identity_id,
        machine_id_bytes,
        epoch,
        caps,
    );

    match result {
        Ok((kp, certificate)) => {
            let pk = kp.public_key();
            let did = pk.did();
            let keypair = Arc::new(kp);
            app.identity_state.machine_keys.push(DerivedMachineKey {
                machine_id: machine_id_bytes,
                epoch,
                capabilities: caps,
                did,
                public_key: pk,
                certificate,
                keypair,
            });
            app.identity_state.error = None;
            app.identity_state.pending_save = true;
        }
        Err(e) => {
            app.identity_state.error = Some(format!("Derivation failed: {e}"));
        }
    }
}

fn render_save_profile(app: &mut ZodeApp, ui: &mut egui::Ui) {
    let has_session_key = app.vault_session.vault_key.is_some();
    let mut do_save = false;

    section(ui, "SAVE PROFILE", |ui| {
        if has_session_key {
            hint_label(ui, "Vault will be updated using your session key.");
            ui.add_space(spacing::MD);
            if action_button(ui, "Update Vault") {
                do_save = true;
            }
        } else {
            hint_label(
                ui,
                "Save your identity and machine keys to an encrypted vault on disk.",
            );
            ui.add_space(spacing::MD);

            form_grid(ui, "save_profile_form", |ui| {
                field_label(ui, "Profile Name");
                ui.add(
                    egui::TextEdit::singleline(&mut app.identity_state.save_profile_name)
                        .desired_width(200.0),
                );
                ui.end_row();

                field_label(ui, "Password");
                // egui may keep copies of typed text outside our control
                // (residual risk); our buffer is zeroized after use.
                ui.add(
                    text_input_password(&mut app.identity_state.save_password, 200.0)
                        .hint_text("Vault encryption password"),
                );
                ui.end_row();
            });

            ui.add_space(spacing::MD);
            if action_button(ui, "Save Profile") {
                do_save = true;
            }
        }

        if let Some(ref status) = app.identity_state.save_status {
            ui.add_space(spacing::SM);
            status_label(ui, status);
        }
    });

    if do_save {
        save_profile_to_disk(app);
    }
}

fn save_profile_to_disk(app: &mut ZodeApp) {
    let Some(root_key) = app.vault_session.root_key.clone() else {
        app.identity_state.save_status = Some("No identity loaded".into());
        return;
    };
    let mk = match app.identity_state.machine_keys.last() {
        Some(mk) => mk,
        None => {
            app.identity_state.save_status = Some("No machine key to save".into());
            return;
        }
    };

    // All zeros (no running node) means "not set": unlock generates one.
    let node_key_seed = zeroize::Zeroizing::new(
        app.zode
            .as_ref()
            .map(|z| *z.node_key().seed())
            .unwrap_or_default(),
    );

    let plaintext = match vault::keys::build_plaintext(
        &root_key,
        app.identity_state.identity_id,
        mk,
        &node_key_seed,
    ) {
        Ok(pt) => pt,
        Err(e) => {
            app.identity_state.save_status = Some(e);
            return;
        }
    };

    let base = profile::base_dir();

    if let Some(ref profile_id) = app.active_profile_id.clone() {
        let Some(vault_key) = app.vault_session.vault_key.as_ref() else {
            app.identity_state.save_status =
                Some("Session key missing: lock and unlock to save.".into());
            return;
        };
        match profile::update_vault(&base, profile_id, &plaintext, vault_key) {
            Ok(()) => {
                app.identity_state.pending_save = false;
                app.identity_state.save_status = Some("Vault updated.".into());
            }
            Err(e) => {
                app.identity_state.save_status = Some(format!("Save failed: {e}"));
            }
        }
    } else {
        if app.identity_state.save_password.is_empty() {
            app.identity_state.save_status = Some("Password is required.".into());
            return;
        }
        let name = app.identity_state.save_profile_name.clone();
        if name.is_empty() {
            app.identity_state.save_status = Some("Profile name is required.".into());
            return;
        }

        let sealed = vault::encrypt_vault(&plaintext, &app.identity_state.save_password);
        app.identity_state.save_password.zeroize();
        let (sealed_vault, vault_key) = match sealed {
            Ok(v) => v,
            Err(e) => {
                app.identity_state.save_status = Some(format!("Save failed: {e}"));
                return;
            }
        };

        let peer_id = app
            .zode
            .as_ref()
            .map(|z| z.status().zode_id)
            .unwrap_or_default();
        let did = app.identity_state.did.clone().unwrap_or_default();

        match profile::create_profile(
            &base,
            profile::CreateProfileParams {
                name,
                peer_id,
                did,
                sealed_vault,
            },
        ) {
            Ok(meta) => {
                app.active_profile_id = Some(meta.id.clone());
                app.vault_session.vault_key = Some(vault_key);
                app.identity_state.pending_save = false;
                app.identity_state.save_status = Some("Profile saved.".into());
                app.profiles.push(meta);
            }
            Err(e) => {
                app.identity_state.save_status = Some(format!("Save failed: {e}"));
            }
        }
    }
}

fn render_profile_panel(app: &mut ZodeApp, ui: &mut egui::Ui) {
    let profile_id = match app.active_profile_id.as_ref() {
        Some(id) => id.clone(),
        None => return,
    };
    let meta = app.profiles.iter().find(|p| p.id == profile_id).cloned();
    let mut do_delete = false;

    section(ui, "PROFILE", |ui| {
        if let Some(ref meta) = meta {
            info_grid(ui, "profile_panel_grid", |ui| {
                kv_row(ui, "Name", &meta.name);
                if !meta.did.is_empty() {
                    field_label(ui, "DID");
                    ui.horizontal(|ui| {
                        ui.monospace(shorten_id(&meta.did, 16, 8));
                        copy_button(ui, &meta.did);
                    });
                    ui.end_row();
                }
                if !meta.peer_id.is_empty() {
                    field_label(ui, "Peer");
                    ui.horizontal(|ui| {
                        ui.monospace(shorten_id(&meta.peer_id, 16, 8));
                        copy_button(ui, &meta.peer_id);
                    });
                    ui.end_row();
                }
            });
        }

        if let Some(ref status) = app.identity_state.save_status {
            ui.add_space(spacing::SM);
            status_label(ui, status);
        }

        ui.add_space(spacing::LG);

        if app.confirm_delete_profile.as_deref() == Some(&*profile_id) {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Delete this profile?")
                        .size(font_size::ACTION)
                        .color(colors::ERROR),
                );
                if danger_button(ui, "Yes, delete") {
                    do_delete = true;
                }
                if link_button(ui, "Cancel") {
                    app.confirm_delete_profile = None;
                }
            });
        } else if link_button(ui, "Delete profile") {
            app.confirm_delete_profile = Some(profile_id.clone());
        }
    });

    if do_delete {
        app.do_delete_profile(&profile_id);
    }
}
