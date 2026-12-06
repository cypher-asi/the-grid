//! The Interlink tab: channel header, messages and compose box.

use eframe::egui;

use super::actions::{drain_updates, load_history};
use super::keys::ChannelAccess;
use super::render_channels::{render_channel_panel, render_membership};
use super::state::{ActiveChannel, InterlinkState};
use crate::app::ZodeApp;
use crate::components::{
    error_label, failed_icon, info_grid, kv_row, section, std_button, text_input, verified_icon,
};
use crate::helpers::{day_index, format_day_label, format_timestamp_ms, shorten_zid};
use crate::state::{DisplayMessage, SignatureStatus};

/// Something the user asked for while the tab was drawn.
pub(super) enum UiAction {
    Open(usize),
    Leave(usize),
    Create,
    Join,
    AddMember,
    Send,
    LoadHistory,
}

pub(crate) fn render_interlink(app: &mut ZodeApp, ui: &mut egui::Ui) {
    if app
        .interlink_state
        .as_ref()
        .is_none_or(|il| !il.initialized)
    {
        app.init_interlink();
    }
    let Some(il) = app.interlink_state.as_mut() else {
        return;
    };
    drain_updates(il);
    let mut actions = Vec::new();
    egui::SidePanel::left("interlink_channels")
        .resizable(false)
        .default_width(230.0)
        .show_inside(ui, |ui| render_channel_panel(il, ui, &mut actions));
    render_header(il, ui, &mut actions);
    render_messages(il, ui, &mut actions);
    render_compose(il, ui, &mut actions);
    for action in actions {
        apply(app, action);
    }
}

fn apply(app: &mut ZodeApp, action: UiAction) {
    match action {
        UiAction::Open(index) => app.open_channel(index),
        UiAction::Leave(index) => app.leave_channel(index),
        UiAction::Create => app.create_channel(),
        UiAction::Join => app.join_channel(),
        UiAction::AddMember => app.add_member(),
        UiAction::Send => app.send_message(),
        UiAction::LoadHistory => load_history(app),
    }
}

fn render_header(il: &mut InterlinkState, ui: &mut egui::Ui, actions: &mut Vec<UiAction>) {
    let Some(active) = il.active.as_ref() else {
        if let Some(ref err) = il.error {
            error_label(ui, err);
        }
        return;
    };
    section(ui, "INTERLINK", |ui| {
        info_grid(ui, "interlink_info_grid", |ui| {
            kv_row(ui, "Channel", &active.entry.name);
            kv_row(ui, "Mode", mode_description(active));
            kv_row(ui, "Access", &access_description(&active.access));
            kv_row(ui, "Messages", &active.messages.len().to_string());
        });
    });
    if matches!(active.access, ChannelAccess::Member { .. }) {
        render_membership(il, ui, actions);
    }
    if let Some(ref err) = il.error {
        error_label(ui, err);
    }
}

fn mode_description(active: &ActiveChannel) -> &'static str {
    match active.entry.mode {
        grid_core::ChannelMode::Public => "Public: plaintext, anyone can read",
        grid_core::ChannelMode::Encrypted => "Encrypted: members only",
    }
}

fn access_description(access: &ChannelAccess) -> String {
    match access {
        ChannelAccess::Public => "Open to everyone".into(),
        ChannelAccess::WaitingForKey => "Looking for the channel key...".into(),
        ChannelAccess::NotAMember(_) => "You are not a member of this channel".into(),
        ChannelAccess::Member { record, .. } => {
            format!("Member ({} members)", record.envelopes.len())
        }
        ChannelAccess::KeyError(e) => format!("Cannot open the channel key: {e}"),
    }
}

fn render_messages(il: &mut InterlinkState, ui: &mut egui::Ui, actions: &mut Vec<UiAction>) {
    let should_scroll = il.scroll_to_bottom;
    il.scroll_to_bottom = false;
    let Some(active) = il.active.as_ref() else {
        return;
    };
    let has_more_history = active.earliest_loaded_index > 0;
    let history_loading = active.history_rx.is_some();
    let available = ui.available_height() - 40.0;
    let scroll_output = egui::ScrollArea::vertical()
        .max_height(available.max(100.0))
        .auto_shrink([false, false])
        .stick_to_bottom(true)
        .show(ui, |ui| {
            if let Some(notice) = unreadable_notice(&active.access) {
                ui.label(egui::RichText::new(notice).weak().italics());
                return;
            }
            if history_loading {
                ui.vertical_centered(|ui| ui.spinner());
                ui.add_space(4.0);
            } else if !has_more_history && !active.messages.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new("Beginning of conversation")
                            .weak()
                            .italics()
                            .small(),
                    );
                });
                ui.add_space(4.0);
            }
            render_message_list(ui, &active.messages);
            if should_scroll {
                ui.scroll_to_cursor(Some(egui::Align::BOTTOM));
            }
        });
    ui.separator();
    if has_more_history && !history_loading && scroll_output.state.offset.y < 30.0 {
        actions.push(UiAction::LoadHistory);
    }
}

/// Why the channel's messages cannot be shown, if they cannot.
fn unreadable_notice(access: &ChannelAccess) -> Option<&'static str> {
    match access {
        ChannelAccess::Public | ChannelAccess::Member { .. } => None,
        ChannelAccess::WaitingForKey => Some(
            "Waiting for the channel key record from the network. \
             Messages appear once it arrives and you are a member.",
        ),
        ChannelAccess::NotAMember(_) => Some(
            "You are not a member of this channel. Share your machine key \
             with its creator to be added.",
        ),
        ChannelAccess::KeyError(_) => Some("The channel key could not be opened."),
    }
}

fn render_message_list(ui: &mut egui::Ui, messages: &[DisplayMessage]) {
    if messages.is_empty() {
        ui.label(
            egui::RichText::new("No messages yet. Type something below!")
                .weak()
                .italics(),
        );
        return;
    }
    let mut last_day: Option<u32> = None;
    for msg in messages {
        if msg.timestamp_ms > 0 {
            let day = day_index(msg.timestamp_ms);
            if last_day != Some(day) {
                render_day_separator(ui, &format_day_label(msg.timestamp_ms));
                last_day = Some(day);
            }
        }
        render_single_message(ui, msg);
    }
}

fn render_day_separator(ui: &mut egui::Ui, label: &str) {
    ui.add_space(4.0);
    ui.vertical_centered(|ui| {
        ui.label(
            egui::RichText::new(format!("--- {label} ---"))
                .weak()
                .small(),
        );
    });
    ui.add_space(2.0);
}

fn render_single_message(ui: &mut egui::Ui, msg: &DisplayMessage) {
    let time = format_timestamp_ms(msg.timestamp_ms);
    let name = shorten_zid(&msg.sender, 6);
    let status_width = 90.0;
    let content_max = (ui.available_width() - status_width).max(0.0);
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_max_width(content_max);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(format!("[{time}]")).monospace().weak());
                ui.label(egui::RichText::new(format!("{name}:")).monospace().strong());
                ui.add(egui::Label::new(&msg.content).wrap());
            });
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            render_signature_status(ui, msg.signature_status);
        });
    });
}

/// The writer-signature status of a message, shown for every message.
fn render_signature_status(ui: &mut egui::Ui, status: SignatureStatus) {
    let label = match status {
        SignatureStatus::Verified => "signed",
        SignatureStatus::Failed => "bad signature",
        SignatureStatus::None => "unsigned",
    };
    ui.label(egui::RichText::new(label).weak().small());
    match status {
        SignatureStatus::Verified => verified_icon(ui),
        SignatureStatus::Failed => failed_icon(ui),
        SignatureStatus::None => {}
    }
}

fn render_compose(il: &mut InterlinkState, ui: &mut egui::Ui, actions: &mut Vec<UiAction>) {
    let can_write = il.active.as_ref().is_some_and(|a| {
        matches!(
            a.access,
            ChannelAccess::Public | ChannelAccess::Member { .. }
        )
    });
    ui.add_enabled_ui(can_write, |ui| {
        ui.horizontal(|ui| {
            let should_focus = il.focus_compose && can_write;
            il.focus_compose = false;
            let hint = if can_write {
                "Type a message..."
            } else {
                "You cannot write to this channel"
            };
            let resp =
                ui.add(text_input(&mut il.compose, ui.available_width() - 70.0).hint_text(hint));
            if should_focus {
                resp.request_focus();
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                actions.push(UiAction::Send);
                resp.request_focus();
            }
            if std_button(ui, "Send") {
                actions.push(UiAction::Send);
            }
        });
    });
}
