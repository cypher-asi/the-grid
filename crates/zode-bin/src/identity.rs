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
use crate::vault::root_key::{self, MachineKeySpec, SHARE_TOTAL};
use crate::vault::VaultPlaintext;

pub(crate) fn render_identity(app: &mut ZodeApp, ui: &mut egui::Ui) {
    if app.identity_state.recovery_mode {
        render_recovery(app, ui);
    } else if app.identity_state.has_identity() {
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

/// Generate a new root key, make it the session identity and derive the
/// first machine key. No shares are made until the user exports them.
pub(crate) fn generate_new_identity(app: &mut ZodeApp) {
    let mut identity_id = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut identity_id);

    match root_key::generate_root_key() {
        Ok(root) => install_root_key(app, root, identity_id),
        Err(e) => app.identity_state.error = Some(format!("Generation failed: {e}")),
    }
}

/// Make `root` the session identity, then derive a machine key from it.
fn install_root_key(app: &mut ZodeApp, root: zid::NeuralKey, identity_id: [u8; 16]) {
    let identity = match root_key::root_identity(&root, identity_id) {
        Ok(identity) => identity,
        Err(e) => {
            app.identity_state.error = Some(format!("Identity derivation failed: {e}"));
            return;
        }
    };
    let state = &mut app.identity_state;
    state.hide_shares();
    state.root_key = Some(root);
    state.identity_id = identity_id;
    state.verifying_key = Some(identity.verifying_key);
    state.did = Some(identity.did);
    state.error = None;
    auto_derive_machine_key(app);
}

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
                &format!("{} of {SHARE_TOTAL}", app.identity_state.threshold),
            );
        });

        ui.add_space(spacing::MD);

        ui.horizontal(|ui| {
            if app.identity_state.show_shares {
                if std_button(ui, "Hide Shares") {
                    app.identity_state.hide_shares();
                }
            } else if std_button(ui, "Export Shares") {
                app.identity_state.export_shares();
            }
            ui.add_space(spacing::MD);
            if std_button(ui, "Clear Identity") {
                app.identity_state = Default::default();
            }
        });

        if app.identity_state.show_shares {
            ui.add_space(spacing::MD);
            warn_label(ui, EXPORT_WARNING);
            ui.add_space(spacing::SM);
            for share in &app.identity_state.shares {
                let hex = zeroize::Zeroizing::new(share.to_hex());
                ui.horizontal(|ui| {
                    ui.monospace(
                        egui::RichText::new(format!(
                            "Share {}: {}...",
                            share.index(),
                            hex.get(..24).unwrap_or(&hex)
                        ))
                        .weak(),
                    );
                    copy_button(ui, &hex);
                });
            }
        }
    });
}

/// Shown above exported shares.
pub(crate) const EXPORT_WARNING: &str = "Store these shares in separate secure locations. \
     Each export is a new set: keep shares from one export together.";

fn render_recovery(app: &mut ZodeApp, ui: &mut egui::Ui) {
    section(ui, "RECOVER IDENTITY", |ui| {
        hint_label(
            ui,
            "Enter your Shamir shares (hex-encoded) to recover your identity.",
        );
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
                app.identity_state.clear_recovery_inputs();
                app.identity_state.error = None;
            }
        });
    });
}

/// Combine the typed shares into the root key and make it the session
/// identity. The vault stores the root key, not the shares.
pub(crate) fn attempt_recovery(app: &mut ZodeApp) {
    let parsed: Result<Vec<ShamirShare>, _> = app
        .identity_state
        .recovery_inputs
        .iter()
        .map(|h| ShamirShare::from_hex(h.trim()))
        .collect();

    let shares = match parsed {
        Ok(s) if s.is_empty() => {
            app.identity_state.error = Some("Enter at least one share.".into());
            return;
        }
        Ok(s) => s,
        Err(e) => {
            app.identity_state.error = Some(format!("Invalid share: {e}"));
            return;
        }
    };

    let mut identity_id = app.identity_state.identity_id;
    if identity_id == [0u8; 16] {
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut identity_id);
    }

    match root_key::root_key_from_shares(&shares) {
        Ok(root) => {
            install_root_key(app, root, identity_id);
            if app.identity_state.error.is_none() {
                app.identity_state.recovery_mode = false;
                app.identity_state.clear_recovery_inputs();
            }
        }
        Err(e) => {
            app.identity_state.error = Some(format!("Recovery failed: {e}"));
        }
    }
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
    let Some(root) = app.identity_state.root_key.as_ref() else {
        app.identity_state.error = Some("No identity loaded.".into());
        return;
    };
    let mut machine_id = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut machine_id);
    let spec = MachineKeySpec {
        identity_id: app.identity_state.identity_id,
        machine_id,
        epoch: (app.identity_state.machine_keys.len() as u64) + 1,
        capabilities: MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
    };

    match root_key::derive_machine_key(root, spec) {
        Ok(mk) => {
            app.identity_state.machine_keys.push(mk);
            app.identity_state.error = None;
            app.identity_state.pending_save = true;
        }
        Err(e) => {
            app.identity_state.error = Some(format!("Derivation failed: {e}"));
        }
    }
}

fn render_save_profile(app: &mut ZodeApp, ui: &mut egui::Ui) {
    let has_session_key = app.session_vault_key.is_some();
    let mut do_save = false;

    section(ui, "SAVE PROFILE", |ui| {
        if has_session_key {
            hint_label(ui, "Vault will be updated with this session's vault key.");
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
    let Some(mk) = app.identity_state.machine_keys.last() else {
        app.identity_state.save_status = Some("No machine key to save".into());
        return;
    };

    let libp2p_bytes = app
        .zode
        .as_ref()
        .map(|z| z.keypair_protobuf().to_vec())
        .unwrap_or_default();

    let Some(plaintext) = app.identity_state.vault_plaintext(mk, libp2p_bytes) else {
        app.identity_state.save_status = Some("No identity to save".into());
        return;
    };

    let base = profile::base_dir();

    if let Some(profile_id) = app.active_profile_id.clone() {
        let Some(vault_key) = app.session_vault_key.as_ref() else {
            app.identity_state.save_status =
                Some("Save failed: no vault key for this session; lock and unlock again.".into());
            return;
        };
        match profile::update_vault(&base, &profile_id, &plaintext, vault_key) {
            Ok(()) => {
                app.identity_state.pending_save = false;
                app.identity_state.save_status = Some("Vault updated.".into());
            }
            Err(e) => {
                app.identity_state.save_status = Some(format!("Save failed: {e}"));
            }
        }
    } else {
        create_profile_from_identity_tab(app, plaintext);
    }
}

fn create_profile_from_identity_tab(app: &mut ZodeApp, plaintext: VaultPlaintext) {
    if app.identity_state.save_password.is_empty() {
        app.identity_state.save_status = Some("Password is required.".into());
        return;
    }
    let name = app.identity_state.save_profile_name.clone();
    if name.is_empty() {
        app.identity_state.save_status = Some("Profile name is required.".into());
        return;
    }

    let peer_id = app
        .zode
        .as_ref()
        .map(|z| z.status().zode_id)
        .unwrap_or_default();
    let did = app.identity_state.did.clone().unwrap_or_default();

    let result = profile::create_profile(
        &profile::base_dir(),
        profile::CreateProfileParams {
            name,
            peer_id,
            did,
            plaintext,
        },
        &app.identity_state.save_password,
    );
    // The session keeps the derived vault key, never the password.
    app.identity_state.save_password.zeroize();
    match result {
        Ok((meta, vault_key)) => {
            app.active_profile_id = Some(meta.id.clone());
            app.session_vault_key = Some(vault_key);
            app.identity_state.pending_save = false;
            app.identity_state.save_status = Some("Profile saved.".into());
            app.profiles.push(meta);
        }
        Err(e) => {
            app.identity_state.save_status = Some(format!("Save failed: {e}"));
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
