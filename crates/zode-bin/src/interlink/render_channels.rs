//! The channel side panel (list, create and join, the user's machine key)
//! and the membership box of an encrypted channel.

use eframe::egui;
use grid_core::ChannelMode;

use super::actions::is_creator;
use super::render::UiAction;
use super::state::InterlinkState;
use crate::components::{
    copy_button, field_label, hint_label, muted_label, std_button, text_input,
};
use crate::helpers::shorten_zid;

pub(super) fn render_channel_panel(
    il: &mut InterlinkState,
    ui: &mut egui::Ui,
    actions: &mut Vec<UiAction>,
) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        field_label(ui, "CHANNELS");
        render_channel_list(il, ui, actions);
        ui.separator();
        render_channel_form(il, ui, actions);
        ui.separator();
        render_own_key(il, ui);
    });
}

fn render_channel_list(il: &InterlinkState, ui: &mut egui::Ui, actions: &mut Vec<UiAction>) {
    let Some(list) = il.channels.as_ref() else {
        return;
    };
    let active = il.active.as_ref().map(|a| a.index);
    let can_leave = list.channels.len() > 1;
    for (index, entry) in list.channels.iter().enumerate() {
        ui.horizontal(|ui| {
            let icon = match entry.mode {
                ChannelMode::Public => egui_phosphor::regular::GLOBE,
                ChannelMode::Encrypted => egui_phosphor::regular::LOCK,
            };
            let label = format!("{icon} {}", entry.name);
            if ui
                .selectable_label(active == Some(index), label)
                .on_hover_text(format!("{} channel", entry.mode_label()))
                .clicked()
            {
                actions.push(UiAction::Open(index));
            }
            if can_leave
                && ui
                    .small_button(egui_phosphor::regular::X)
                    .on_hover_text("Remove from your list")
                    .clicked()
            {
                actions.push(UiAction::Leave(index));
            }
        });
    }
}

fn render_channel_form(il: &mut InterlinkState, ui: &mut egui::Ui, actions: &mut Vec<UiAction>) {
    field_label(ui, "NEW OR EXISTING CHANNEL");
    ui.add(text_input(&mut il.forms.name, ui.available_width()).hint_text("Channel name"));
    ui.horizontal(|ui| {
        ui.radio_value(&mut il.forms.mode, ChannelMode::Encrypted, "Encrypted");
        ui.radio_value(&mut il.forms.mode, ChannelMode::Public, "Public");
    });
    hint_label(
        ui,
        "The mode is fixed once chosen. Encrypted channels are readable by \
         members only; public channels by anyone.",
    );
    ui.horizontal(|ui| {
        if std_button(ui, "Create") {
            actions.push(UiAction::Create);
        }
        if std_button(ui, "Join") {
            actions.push(UiAction::Join);
        }
    });
    if let Some(ref status) = il.forms.status {
        muted_label(ui, status);
    }
}

fn render_own_key(il: &InterlinkState, ui: &mut egui::Ui) {
    let Some(identity) = il.identity.as_ref() else {
        return;
    };
    field_label(ui, "YOUR MACHINE KEY");
    hint_label(ui, "Share it with a channel's creator so they can add you.");
    ui.horizontal(|ui| {
        let hex = &identity.public_key_hex;
        let preview = format!(
            "{}...{}",
            hex.get(..12).unwrap_or(hex),
            hex.get(hex.len().saturating_sub(8)..).unwrap_or("")
        );
        ui.label(egui::RichText::new(preview).monospace().weak())
            .on_hover_text(format!("{} bytes", hex.len() / 2));
        copy_button(ui, hex);
    });
}

/// Members of the open encrypted channel and, for its creator, the form
/// that adds one.
pub(super) fn render_membership(
    il: &mut InterlinkState,
    ui: &mut egui::Ui,
    actions: &mut Vec<UiAction>,
) {
    let creator = is_creator(il);
    let Some(record) = il.active.as_ref().and_then(|a| a.access.record()) else {
        return;
    };
    let members: Vec<String> = record
        .envelopes
        .iter()
        .map(|e| shorten_zid(&e.recipient_fingerprint().to_did(), 6))
        .collect();
    let creator_did = record
        .creator_fingerprint()
        .map(|f| shorten_zid(&f.to_did(), 6))
        .unwrap_or_default();
    egui::CollapsingHeader::new(format!("Members ({})", members.len()))
        .id_salt("interlink_members")
        .show(ui, |ui| {
            muted_label(ui, &format!("Creator: {creator_did}"));
            for member in &members {
                ui.label(egui::RichText::new(member).monospace().small());
            }
        });
    ui.horizontal(|ui| {
        ui.add_enabled_ui(creator, |ui| {
            ui.add(
                text_input(&mut il.forms.member_key, ui.available_width() - 110.0)
                    .hint_text("Member's machine public key (hex)"),
            );
            if std_button(ui, "Add member") {
                actions.push(UiAction::AddMember);
            }
        })
        .response
        .on_disabled_hover_text("Only the channel's creator can add members");
    });
    if !creator {
        hint_label(ui, "Only the channel's creator can add members.");
    }
    if let Some(ref status) = il.forms.member_status {
        muted_label(ui, status);
    }
}
