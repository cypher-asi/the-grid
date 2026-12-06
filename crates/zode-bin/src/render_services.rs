use std::sync::Arc;

use eframe::egui;
use tokio::runtime::Runtime;
use zode::Zode;

use crate::app::ZodeApp;
use crate::components::tokens::{self, font_size, spacing};
use crate::components::{colors, loading_state, muted_label, section};
use crate::state::DetailSelection;

const CARD_WIDTH: f32 = 260.0;
const CARD_HEIGHT: f32 = 130.0;
const CHECKBOX_SIZE: f32 = 18.0;

pub(crate) fn render_services(app: &mut ZodeApp, ui: &mut egui::Ui) {
    let Some(ref zode) = app.zode else {
        loading_state(ui);
        return;
    };

    let zode = Arc::clone(zode);

    section(ui, "DEFAULT SERVICES", |ui| {
        let registry = zode.service_registry();
        let Ok(registry) = registry.try_read() else {
            muted_label(ui, "Loading services…");
            return;
        };

        let services = registry.list_services();
        drop(registry);

        if services.is_empty() {
            muted_label(ui, "No services registered.");
            ui.add_space(spacing::SM);
            muted_label(ui, "Services will appear here when enabled.");
            return;
        }

        let avail_w = ui.available_width();
        let cols = ((avail_w + spacing::MD) / (CARD_WIDTH + spacing::MD))
            .floor()
            .max(1.0) as usize;

        for row in services.chunks(cols) {
            ui.horizontal(|ui| {
                for svc in row {
                    service_card(
                        ui,
                        svc,
                        &app.rt,
                        &zode,
                        &mut app.detail_selection,
                        &mut app.detail_closing,
                    );
                    ui.add_space(spacing::MD);
                }
            });
            ui.add_space(spacing::MD);
        }
    });
}

fn service_card(
    ui: &mut egui::Ui,
    svc: &grid_service::ServiceInfo,
    rt: &Runtime,
    zode: &Arc<Zode>,
    detail_selection: &mut Option<DetailSelection>,
    detail_closing: &mut bool,
) {
    let id_hex = svc.id.to_hex();
    let short_id = &id_hex[..8.min(id_hex.len())];

    let is_selected = *detail_selection == Some(DetailSelection::Service(svc.id));
    let border_color = if is_selected {
        egui::Color32::WHITE
    } else {
        colors::BORDER
    };

    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(CARD_WIDTH, CARD_HEIGHT), egui::Sense::click());

    let painter = ui.painter_at(rect);

    painter.rect(
        rect,
        0.0,
        colors::SURFACE_DARK,
        egui::Stroke::new(tokens::STROKE_DEFAULT, border_color),
        egui::StrokeKind::Inside,
    );

    if resp.hovered() {
        painter.rect(
            rect,
            0.0,
            egui::Color32::from_white_alpha(4),
            egui::Stroke::NONE,
            egui::StrokeKind::Inside,
        );
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let pad = spacing::LG;
    let inner = rect.shrink(pad);

    let cb_rect = egui::Rect::from_min_size(
        egui::pos2(inner.right() - CHECKBOX_SIZE, inner.top()),
        egui::vec2(CHECKBOX_SIZE, CHECKBOX_SIZE),
    );

    let cb_resp = ui.interact(
        cb_rect,
        egui::Id::new(("svc_cb", svc.id)),
        egui::Sense::click(),
    );

    if cb_resp.clicked() {
        let zode = Arc::clone(zode);
        let service_id = svc.id;
        let is_running = svc.running;
        rt.spawn(async move {
            let result = if is_running {
                zode.stop_service(&service_id).await
            } else {
                zode.start_service(&service_id).await
            };
            if let Err(e) = result {
                tracing::error!(
                    service_id = %service_id,
                    error = %e,
                    "failed to toggle service"
                );
            }
        });
    }

    let cb_hovered = cb_resp.hovered();
    let cb_border = if svc.running {
        colors::CONNECTED
    } else if cb_hovered {
        colors::TEXT_SECONDARY
    } else {
        colors::BORDER_SUBTLE
    };
    painter.rect(
        cb_rect,
        0.0,
        if cb_hovered {
            egui::Color32::from_gray(30)
        } else {
            egui::Color32::BLACK
        },
        egui::Stroke::new(tokens::STROKE_DEFAULT, cb_border),
        egui::StrokeKind::Inside,
    );

    if svc.running {
        let cx = cb_rect.center().x;
        let cy = cb_rect.center().y;
        let points = [
            egui::pos2(cx - 4.0, cy),
            egui::pos2(cx - 1.0, cy + 3.0),
            egui::pos2(cx + 4.5, cy - 3.5),
        ];
        painter.line_segment(
            [points[0], points[1]],
            egui::Stroke::new(2.0_f32, colors::CONNECTED),
        );
        painter.line_segment(
            [points[1], points[2]],
            egui::Stroke::new(2.0_f32, colors::CONNECTED),
        );
    }

    if cb_hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let name_rect = egui::Rect::from_min_max(
        inner.left_top(),
        egui::pos2(cb_rect.left() - spacing::SM, inner.top() + 16.0),
    );
    painter.text(
        name_rect.left_top(),
        egui::Align2::LEFT_TOP,
        &svc.descriptor.name,
        egui::FontId::proportional(font_size::SUBTITLE),
        colors::TEXT_HEADING,
    );

    painter.text(
        egui::pos2(inner.left(), inner.top() + 20.0),
        egui::Align2::LEFT_TOP,
        format!("v{}", svc.descriptor.version),
        egui::FontId::proportional(font_size::SMALL),
        colors::TEXT_MUTED,
    );

    if !svc.descriptor.summary.is_empty() {
        let summary_rect = egui::Rect::from_min_max(
            egui::pos2(inner.left(), inner.top() + 38.0),
            egui::pos2(inner.right(), inner.bottom() - 22.0),
        );
        let galley = painter.layout(
            svc.descriptor.summary.clone(),
            egui::FontId::proportional(font_size::ACTION),
            colors::TEXT_SECONDARY,
            summary_rect.width(),
        );
        painter.galley(summary_rect.left_top(), galley, colors::TEXT_SECONDARY);
    }

    let required = svc.descriptor.required_programs.len();
    let owned = svc.descriptor.owned_programs.len();
    let detail = format!("{short_id}…  ·  {required} req, {owned} owned");
    painter.text(
        egui::pos2(inner.left(), inner.bottom() - 14.0),
        egui::Align2::LEFT_TOP,
        detail,
        egui::FontId::proportional(font_size::SMALL),
        colors::TEXT_SECONDARY,
    );

    let status_text = if svc.running { "RUNNING" } else { "INACTIVE" };
    let status_color = if svc.running {
        colors::CONNECTED
    } else {
        colors::ERROR
    };
    painter.text(
        egui::pos2(inner.right(), inner.bottom() - 14.0),
        egui::Align2::RIGHT_TOP,
        status_text,
        egui::FontId::proportional(font_size::SMALL),
        status_color,
    );

    if resp.clicked() && !cb_resp.clicked() {
        *detail_selection = Some(DetailSelection::Service(svc.id));
        *detail_closing = false;
    }
}
