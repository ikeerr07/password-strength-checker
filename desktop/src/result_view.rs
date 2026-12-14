//! Result of an analysis: strength, guess map, what to change and details.

use eframe::egui::{self, Color32, CornerRadius, Rect, Sense};
use password_strength_checker::{PasswordAnalysis, PatternSegment, PatternType, SecurityStatus};

use crate::breach_check::BreachCheck;
use crate::theme::{self, Palette};

pub(crate) fn status_label(status: &SecurityStatus) -> &'static str {
    match status {
        SecurityStatus::VeryWeak => "Very weak",
        SecurityStatus::Weak => "Weak",
        SecurityStatus::Fair => "Fair",
        SecurityStatus::Strong => "Strong",
        SecurityStatus::VeryStrong => "Very strong",
    }
}

pub(crate) fn show(
    ui: &mut egui::Ui,
    analysis: &PasswordAnalysis,
    policy: Option<String>,
    breach_check: &mut BreachCheck,
) {
    let palette = Palette::of(ui);
    let security = &analysis.security;
    let color = palette.strength(&security.status);

    theme::result_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 5.0;
        // Rows of text, not controls: no minimum control height.
        ui.spacing_mut().interact_size.y = 0.0;
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(status_label(&security.status))
                    .text_style(theme::display())
                    .color(color),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(theme::muted(ui, format!("{} / 100", security.score)).size(17.0));
            });
        });
        strength_meter(ui, security.score, color);

        ui.add_space(14.0);
        theme::section(ui, "How it would be guessed");
        guess_map(ui, &analysis.patterns.segments);

        ui.add_space(14.0);
        theme::section(ui, "What to change");
        for recommendation in &security.recommendations {
            bullet(ui, recommendation);
        }

        ui.add_space(14.0);
        theme::section(ui, "Details");
        egui::Grid::new("details")
            .num_columns(2)
            .spacing([18.0, 8.0])
            .show(ui, |ui| {
                ui.label(theme::muted(ui, "Breaches"));
                breach_check.show(ui);
                ui.end_row();

                if let Some(policy) = policy {
                    ui.label(theme::muted(ui, "Security policy"));
                    ui.label(policy);
                    ui.end_row();
                }

                ui.label(theme::muted(ui, "Personal details"));
                ui.label(analysis.personal_info.to_string());
                ui.end_row();

                let entropy = &analysis.entropy;
                ui.label(theme::muted(ui, "Entropy"));
                ui.label(format!(
                    "{:.1} bits left of {:.1}; patterns remove {:.1}.",
                    entropy.adjusted_bits, entropy.estimated_bits, entropy.pattern_penalty_bits
                ));
                ui.end_row();
            });
        ui.add_space(4.0);
        ui.label(
            theme::muted(
                ui,
                "Model estimate. Actual strength depends on how the password was chosen.",
            )
            .small(),
        );
    });
}

/// Five equal bands, one per strength level, filled up to the score.
fn strength_meter(ui: &mut egui::Ui, score: usize, color: Color32) {
    let palette = Palette::of(ui);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 8.0), Sense::hover());
    let gap = 4.0;
    let band = (rect.width() - gap * 4.0) / 5.0;
    let painter = ui.painter();
    for index in 0..5 {
        let left = rect.left() + index as f32 * (band + gap);
        let track = Rect::from_min_size(egui::pos2(left, rect.top()), egui::vec2(band, 8.0));
        painter.rect_filled(track, CornerRadius::same(4), palette.line);
        let filled = (score as f32 - index as f32 * 20.0).clamp(0.0, 20.0) / 20.0;
        if filled > 0.0 {
            let fill = Rect::from_min_size(track.min, egui::vec2(band * filled, 8.0));
            painter.rect_filled(fill, CornerRadius::same(4), color);
        }
    }
}

/// One cell per character, coloured by how an attacker would guess it. The
/// segments carry lengths and categories only, never characters.
fn guess_map(ui: &mut egui::Ui, segments: &[PatternSegment]) {
    let palette = Palette::of(ui);
    let length: usize = segments.iter().map(|segment| segment.len).sum();
    if length == 0 {
        return;
    }
    let gap = 3.0;
    let width = ui.available_width();
    let cell = ((width - gap * (segments.len() - 1) as f32) / length as f32).min(28.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 22.0), Sense::hover());
    let mut left = rect.left();
    for segment in segments {
        let colour = segment_colour(palette, segment);
        let block = Rect::from_min_size(
            egui::pos2(left, rect.top()),
            egui::vec2(cell * segment.len as f32, rect.height()),
        );
        ui.painter()
            .rect_filled(block, CornerRadius::same(3), colour);
        // Cell boundaries show how many characters each part has.
        for position in 1..segment.len {
            let x = block.left() + cell * position as f32;
            ui.painter().line_segment(
                [
                    egui::pos2(x, block.top() + 6.0),
                    egui::pos2(x, block.bottom() - 6.0),
                ],
                egui::Stroke::new(1.0_f32, palette.surface.gamma_multiply(0.45)),
            );
        }
        ui.interact(block, ui.id().with(left.to_bits()), Sense::hover())
            .on_hover_text(segment_text(segment));
        left = block.right() + gap;
    }

    ui.add_space(6.0);
    for segment in segments {
        ui.horizontal(|ui| {
            let (swatch, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
            ui.painter().rect_filled(
                swatch,
                CornerRadius::same(2),
                segment_colour(palette, segment),
            );
            ui.label(segment_text(segment));
        });
    }
}

fn segment_colour(palette: &Palette, segment: &PatternSegment) -> Color32 {
    if segment.kind.is_some() {
        palette.predictable
    } else {
        palette.random
    }
}

pub(crate) fn segment_text(segment: &PatternSegment) -> String {
    let characters = if segment.len == 1 {
        "1 character".to_owned()
    } else {
        format!("{} characters", segment.len)
    };
    let how = match segment.kind {
        None => "guessed one by one",
        Some(kind) => pattern_name(kind),
    };
    format!("{characters}, {how}")
}

/// Singular name of a pattern, as it explains one part of the password.
fn pattern_name(kind: PatternType) -> &'static str {
    match kind {
        PatternType::Numeric => "a numeric sequence",
        PatternType::Alphabetic => "an alphabetic sequence",
        PatternType::RepeatedChar => "a repeated character",
        PatternType::KeyboardPatterns => "a keyboard path",
        PatternType::Common => "a common password",
        PatternType::Dates => "a date or year",
        PatternType::RepeatedPatt => "a repeat of an earlier part",
        PatternType::Leetspeak => "a common password with substitutions",
        PatternType::DictionaryWords => "a dictionary word",
        PatternType::Names => "a name or surname",
    }
}

/// A list item whose wrapped lines align with the text, not the bullet.
fn bullet(ui: &mut egui::Ui, text: &str) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.label(theme::muted(ui, "•"));
        ui.add(egui::Label::new(text).wrap());
    });
}

/// Text shown before any analysis.
pub(crate) fn show_empty(ui: &mut egui::Ui, has_password: bool) {
    let message = if has_password {
        "Press Enter or select Analyze to see how strong it is."
    } else {
        "Type a password to see how strong it is and what to change."
    };
    ui.add_space(8.0);
    ui.label(theme::muted(ui, message));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_text_names_the_length_and_the_way_it_is_guessed() {
        assert_eq!(
            segment_text(&PatternSegment {
                len: 9,
                kind: Some(PatternType::Common)
            }),
            "9 characters, a common password"
        );
        assert_eq!(
            segment_text(&PatternSegment { len: 1, kind: None }),
            "1 character, guessed one by one"
        );
    }
}
