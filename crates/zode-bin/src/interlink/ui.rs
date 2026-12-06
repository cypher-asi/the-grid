//! Interlink tab rendering.

use std::sync::Arc;

use eframe::egui;

use super::sync::load_older_messages;
use crate::app::ZodeApp;
use crate::components::{
    error_label, failed_icon, info_grid, kv_row, section, std_button, text_input, verified_icon,
};
use crate::helpers::{day_index, format_day_label, format_timestamp_ms, shorten_zid};
use crate::state::{DisplayMessage, InterlinkUpdate, SignatureStatus};

pub(crate) fn render_interlink(app: &mut ZodeApp, ui: &mut egui::Ui) {
    if app
        .interlink_state
        .as_ref()
        .is_none_or(|il| !il.initialized)
    {
        app.init_interlink();
    }
    render_interlink_header(app, ui);
    drain_interlink_updates(app);
    render_interlink_messages(app, ui);
    render_interlink_compose(app, ui);
}

fn render_interlink_header(app: &ZodeApp, ui: &mut egui::Ui) {
    let Some(il) = app.interlink_state.as_ref() else {
        return;
    };

    section(ui, "INTERLINK", |ui| {
        if let Some(ref channel_id) = il.channel_id {
            let ch_display = String::from_utf8_lossy(channel_id.as_bytes()).to_string();

            info_grid(ui, "interlink_info_grid", |ui| {
                kv_row(ui, "Channel", &ch_display);
                kv_row(ui, "Mode", "public channel");
                kv_row(ui, "Messages", &format!("{}", il.messages.len()));
                kv_row(ui, "Protocol", "/grid/sector/2.0.0");
            });
        }
    });

    if let Some(ref err) = il.error {
        error_label(ui, err);
    }
}

fn drain_interlink_updates(app: &mut ZodeApp) {
    let Some(il) = app.interlink_state.as_mut() else {
        return;
    };

    if let Some(ref mut rx) = il.update_rx {
        while let Ok(upd) = rx.try_recv() {
            if upd.error.is_some() {
                il.error = upd.error;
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
            let Some(il) = app.interlink_state.as_ref() else {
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
    let (Some(ref program_id), Some(ref sector_id)) = (&il.program_id, &il.sector_id) else {
        return;
    };

    let before = il.earliest_loaded_index;
    if before == 0 || il.history_rx.is_some() {
        return;
    }

    let pid = *program_id;
    let sid = sector_id.clone();
    let (hist_tx, hist_rx) = tokio::sync::mpsc::channel::<InterlinkUpdate>(1);
    il.history_rx = Some(hist_rx);

    std::thread::spawn(move || {
        let (msgs, new_earliest) = load_older_messages(&storage, &pid, &sid, before);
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
