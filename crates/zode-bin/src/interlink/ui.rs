//! Interlink tab rendering.

use std::sync::Arc;

use eframe::egui;

use super::sync::load_older_messages;
use crate::app::ZodeApp;
use crate::components::{
    error_label, failed_icon, info_grid, kv_row, section, std_button, text_input, verified_icon,
};
use crate::helpers::{day_index, format_day_label, format_timestamp_ms, shorten_zid};
use super::actions::mode_label;
use super::state::{InterlinkUpdate, KeyState, NOT_A_MEMBER};
use crate::state::{DisplayMessage, SignatureStatus};

pub(crate) fn render_interlink(app: &mut ZodeApp, ui: &mut egui::Ui) {
    if app
        .interlink_state
        .as_ref()
        .is_none_or(|il| !il.initialized)
    {
        app.init_interlink();
    }
    app.drain_key_updates();
    app.drain_send_results();
    render_interlink_header(app, ui);
    drain_interlink_updates(app);
    render_interlink_messages(app, ui);
    render_interlink_compose(app, ui);
}

fn render_interlink_header(app: &mut ZodeApp, ui: &mut egui::Ui) {
    let Some(il) = app.interlink_state.as_mut() else { return };
    let mut open = None;
    let (mut create, mut join, mut add) = (false, false, false);
    section(ui, "INTERLINK", |ui| {
        ui.horizontal_wrapped(|ui| {
            for (index, entry) in il.list.channels.iter().enumerate() {
                let selected = il.session.as_ref().is_some_and(|s| s.index == index);
                let label = format!("{} ({})", entry.name, mode_label(entry.mode.channel_mode()));
                if ui.selectable_label(selected, label).clicked() { open = Some(index); }
            }
        });
        ui.checkbox(&mut il.forms.show_new, "Create or join a channel");
        if il.forms.show_new {
            ui.add(egui::TextEdit::singleline(&mut il.forms.name).hint_text("Channel name"));
            ui.checkbox(&mut il.forms.encrypted, "Encrypted");
            if il.forms.encrypted {
                ui.add(egui::TextEdit::singleline(&mut il.forms.creator_did).hint_text("Creator DID (optional when joining)"));
            }
            ui.horizontal(|ui| { create = std_button(ui, "Create"); join = std_button(ui, "Join"); });
        }
        if let Some(session) = &il.session {
            info_grid(ui, "interlink_info_grid", |ui| {
                kv_row(ui, "Mode", mode_label(session.mode));
                kv_row(ui, "Messages", &session.messages.len().to_string());
            });
            match &session.key_state {
                KeyState::Searching => { ui.label("Looking for the channel key…"); }
                KeyState::NotAMember => error_label(ui, NOT_A_MEMBER),
                KeyState::Error(e) => error_label(ui, e),
                _ => {}
            }
        }
        if let Some(id) = &il.identity {
            if std_button(ui, "Copy my public key") { ui.ctx().copy_text(id.public_key_hex.clone()); }
        }
        if il.is_creator() {
            ui.add(egui::TextEdit::singleline(&mut il.forms.member_hex).hint_text("Member public key (hex)"));
            add = std_button(ui, "Add member");
        }
        if let Some(notice) = &il.forms.notice { ui.label(notice); }
    });
    if let Some(err) = &il.error { error_label(ui, err); }
    if let Some(index) = open { app.open_channel(index); }
    if create { app.create_channel(); }
    if join { app.join_channel(); }
    if add { app.add_member(); }
}

fn drain_interlink_updates(app: &mut ZodeApp) {
    let Some(il) = app.interlink_state.as_mut() else {
        return;
    };

    let state = il;
    let Some(il) = state.session.as_mut() else { return };
    if let Some(ref mut rx) = il.update_rx {
        while let Ok(upd) = rx.try_recv() {
            if upd.error.is_some() {
                state.error = upd.error;
            }
            for msg in upd.new_messages {
                let h = msg.dedup_hash();
                if il.seen_messages.insert(h) {
                    il.messages.push(msg);
                    il.scroll_to_bottom = true;
                }
            }
        }
    }

    if let Some(ref mut rx) = il.history_rx {
        if let Ok(upd) = rx.try_recv() {
            if let Some(new_earliest) = upd.prepend_earliest {
                let mut older: Vec<DisplayMessage> = Vec::new();
                for msg in upd.new_messages {
                    let h = msg.dedup_hash();
                    if il.seen_messages.insert(h) {
                        older.push(msg);
                    }
                }
                if !older.is_empty() {
                    older.append(&mut il.messages);
                    il.messages = older;
                }
                il.earliest_loaded_index = new_earliest;
            }
            il.history_rx = None;
        }
    }
}

fn render_interlink_messages(app: &mut ZodeApp, ui: &mut egui::Ui) {
    let Some(il) = app.interlink_state.as_mut() else {
        return;
    };
    let Some(il) = il.session.as_mut() else { return };
    if il.codec().is_none() { return; }
    let should_scroll = il.scroll_to_bottom;
    il.scroll_to_bottom = false;
    let has_more_history = il.earliest_loaded_index > 0;
    let history_loading = il.history_rx.is_some();

    let available = ui.available_height() - 40.0;
    let mut load_history = false;

    let scroll_output = egui::ScrollArea::vertical()
        .max_height(available.max(100.0))
        .auto_shrink([false, false])
        .stick_to_bottom(true)
        .show(ui, |ui| {
            let Some(il) = app.interlink_state.as_ref().and_then(|state| state.session.as_ref()) else {
                return;
            };

            if history_loading {
                ui.vertical_centered(|ui| {
                    ui.spinner();
                });
                ui.add_space(4.0);
            } else if !has_more_history && !il.messages.is_empty() {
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

            if il.messages.is_empty() {
                ui.label(
                    egui::RichText::new("No messages yet. Type something below!")
                        .weak()
                        .italics(),
                );
            } else {
                let mut last_day: Option<u32> = None;
                for msg in &il.messages {
                    if msg.timestamp_ms > 0 {
                        let d = day_index(msg.timestamp_ms);
                        if last_day != Some(d) {
                            render_day_separator(ui, &format_day_label(msg.timestamp_ms));
                            last_day = Some(d);
                        }
                    }
                    render_single_message(ui, msg);
                }
            }
            if should_scroll {
                ui.scroll_to_cursor(Some(egui::Align::BOTTOM));
            }
        });
    ui.separator();

    if has_more_history && !history_loading && scroll_output.state.offset.y < 30.0 {
        load_history = true;
    }

    if load_history {
        do_load_history(app);
    }
}

fn do_load_history(app: &mut ZodeApp) {
    let storage = match app.zode {
        Some(ref z) => Arc::clone(z.storage()),
        None => return,
    };
    let Some(il) = app.interlink_state.as_mut() else {
        return;
    };
    let Some(identity) = &il.identity else { return };
    let Some(il) = il.session.as_mut() else { return };
    let Some(codec) = il.codec() else { return };
    let pid = identity.program_id;
    let sid = il.sector_id.clone();

    let before = il.earliest_loaded_index;
    if before == 0 || il.history_rx.is_some() {
        return;
    }

    let (hist_tx, hist_rx) = tokio::sync::mpsc::channel::<InterlinkUpdate>(1);
    il.history_rx = Some(hist_rx);

    std::thread::spawn(move || {
        let (msgs, new_earliest) = load_older_messages(&storage, &codec, &pid, &sid, before);
        let _ = hist_tx.blocking_send(InterlinkUpdate {
            new_messages: msgs,
            error: None,
            prepend_earliest: Some(new_earliest),
        });
    });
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

    let icon_width = match msg.signature_status {
        SignatureStatus::Verified | SignatureStatus::Failed => 14.0 + 4.0,
        SignatureStatus::None => 0.0,
    };

    let total = ui.available_width();
    let content_max = (total - icon_width).max(0.0);

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_max_width(content_max);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(format!("[{time}]")).monospace().weak());
                ui.label(egui::RichText::new(format!("{name}:")).monospace().strong());
                ui.add(egui::Label::new(&msg.content).wrap());
            });
        });

        ui.with_layout(
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| match msg.signature_status {
                SignatureStatus::Verified => verified_icon(ui),
                SignatureStatus::Failed => failed_icon(ui),
                SignatureStatus::None => {}
            },
        );
    });
}

fn render_interlink_compose(app: &mut ZodeApp, ui: &mut egui::Ui) {
    let mut do_send = false;
    ui.horizontal(|ui| {
        let Some(il) = app.interlink_state.as_mut() else {
            return;
        };
        let should_focus = il.focus_compose;
        il.focus_compose = false;
        let resp = ui.add(
            text_input(&mut il.compose, ui.available_width() - 70.0).hint_text("Type a message..."),
        );
        if should_focus {
            resp.request_focus();
        }
        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            do_send = true;
            resp.request_focus();
        }
        if std_button(ui, "Send") {
            do_send = true;
        }
    });
    if do_send {
        app.send_message();
    }
}
