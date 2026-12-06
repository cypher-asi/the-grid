use eframe::egui;

use super::tokens::WIDGET_HEIGHT;

pub(crate) fn text_input(buf: &mut String, width: f32) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(buf)
        .desired_width(width)
        .margin(egui::Margin::symmetric(4, 0))
        .vertical_align(egui::Align::Center)
        .min_size(egui::vec2(0.0, WIDGET_HEIGHT))
}

/// Password text input with consistent styling. The buffer must be a
/// zeroizing one; egui may still keep copies of the typed text in its own
/// buffers (undo history, IME state), which cannot be wiped from here.
pub(crate) fn text_input_password(
    buf: &mut zeroize::Zeroizing<String>,
    width: f32,
) -> egui::TextEdit<'_> {
    text_input(buf, width).password(true)
}
