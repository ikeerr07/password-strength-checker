//! Colours, type and widget styles of the window.
//!
//! The light theme is the default; the dark one follows the system setting.
//! Atkinson Hyperlegible was designed so that similar characters such as
//! `l 1 I |` and `0 O o` cannot be mistaken, which matters when reading or
//! copying a password.

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Theme, Visuals,
};
use password_strength_checker::SecurityStatus;

const SANS: &str = "Atkinson Hyperlegible Next";
const SANS_SEMIBOLD: &str = "Atkinson Hyperlegible Next SemiBold";
const MONO: &str = "Atkinson Hyperlegible Mono";

/// Family for headings and emphasis.
pub(crate) fn semibold() -> FontFamily {
    FontFamily::Name(SANS_SEMIBOLD.into())
}

/// Largest text: the strength of an analysed password.
pub(crate) fn display() -> TextStyle {
    TextStyle::Name("Display".into())
}

pub(crate) struct Palette {
    pub background: Color32,
    pub surface: Color32,
    pub ink: Color32,
    pub muted: Color32,
    pub line: Color32,
    /// Text on an ink-filled button.
    pub on_ink: Color32,
    /// From very weak to very strong.
    pub strength: [Color32; 5],
    /// Guess map: a part that a pattern explains, and one guessed character by character.
    pub predictable: Color32,
    pub random: Color32,
}

const LIGHT: Palette = Palette {
    background: Color32::from_rgb(0xEE, 0xF1, 0xF4),
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    ink: Color32::from_rgb(0x17, 0x20, 0x2A),
    muted: Color32::from_rgb(0x5B, 0x66, 0x73),
    line: Color32::from_rgb(0xD5, 0xDB, 0xE2),
    on_ink: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    strength: [
        Color32::from_rgb(0xB4, 0x23, 0x18),
        Color32::from_rgb(0xC4, 0x50, 0x0E),
        Color32::from_rgb(0xA1, 0x62, 0x07),
        Color32::from_rgb(0x0F, 0x76, 0x6E),
        Color32::from_rgb(0x11, 0x5E, 0x59),
    ],
    predictable: Color32::from_rgb(0xD9, 0x6C, 0x3B),
    random: Color32::from_rgb(0x2B, 0x8A, 0x80),
};

const DARK: Palette = Palette {
    background: Color32::from_rgb(0x1A, 0x20, 0x28),
    surface: Color32::from_rgb(0x22, 0x2A, 0x33),
    ink: Color32::from_rgb(0xE6, 0xEB, 0xF0),
    muted: Color32::from_rgb(0x9A, 0xA5, 0xB1),
    line: Color32::from_rgb(0x36, 0x40, 0x4B),
    on_ink: Color32::from_rgb(0x17, 0x20, 0x2A),
    strength: [
        Color32::from_rgb(0xF0, 0x81, 0x6F),
        Color32::from_rgb(0xF2, 0x9A, 0x5C),
        Color32::from_rgb(0xE0, 0xB4, 0x4C),
        Color32::from_rgb(0x4F, 0xC1, 0xAE),
        Color32::from_rgb(0x63, 0xD3, 0xC0),
    ],
    predictable: Color32::from_rgb(0xE8, 0x8A, 0x5C),
    random: Color32::from_rgb(0x4F, 0xB3, 0xA6),
};

impl Palette {
    /// Palette of the theme `ui` is drawn with.
    pub(crate) fn of(ui: &egui::Ui) -> &'static Self {
        if ui.visuals().dark_mode {
            &DARK
        } else {
            &LIGHT
        }
    }

    pub(crate) fn strength(&self, status: &SecurityStatus) -> Color32 {
        self.strength[match status {
            SecurityStatus::VeryWeak => 0,
            SecurityStatus::Weak => 1,
            SecurityStatus::Fair => 2,
            SecurityStatus::Strong => 3,
            SecurityStatus::VeryStrong => 4,
        }]
    }
}

/// Installs the fonts, type scale and both themes.
pub(crate) fn install(context: &egui::Context) {
    context.set_fonts(fonts());
    context.all_styles_mut(|style| {
        style.text_styles = [
            (TextStyle::Small, FontId::proportional(13.0)),
            (TextStyle::Body, FontId::proportional(15.0)),
            (TextStyle::Button, FontId::proportional(15.0)),
            (TextStyle::Monospace, FontId::monospace(15.0)),
            (TextStyle::Heading, FontId::new(17.0, semibold())),
            (display(), FontId::new(28.0, semibold())),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(14.0, 7.0);
        style.spacing.interact_size.y = 32.0;
    });
    context.set_visuals_of(Theme::Light, visuals(&LIGHT, Visuals::light()));
    context.set_visuals_of(Theme::Dark, visuals(&DARK, Visuals::dark()));
}

fn fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    for (name, data) in [
        (
            SANS,
            &include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-Regular.ttf")[..],
        ),
        (
            SANS_SEMIBOLD,
            &include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-SemiBold.ttf")[..],
        ),
        (
            MONO,
            &include_bytes!("../assets/fonts/AtkinsonHyperlegibleMono-Regular.ttf")[..],
        ),
    ] {
        fonts
            .font_data
            .insert(name.into(), FontData::from_static(data).into());
    }
    // The bundled egui fonts stay as fallbacks for scripts and symbols that
    // Atkinson Hyperlegible does not cover.
    let fallbacks = fonts.families[&FontFamily::Proportional].clone();
    let family = |first: &str| {
        std::iter::once(first.to_owned())
            .chain(fallbacks.iter().cloned())
            .collect::<Vec<_>>()
    };
    fonts
        .families
        .insert(FontFamily::Proportional, family(SANS));
    fonts.families.insert(semibold(), family(SANS_SEMIBOLD));
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, MONO.into());
    fonts
}

fn visuals(palette: &Palette, mut visuals: Visuals) -> Visuals {
    let radius = CornerRadius::same(6);
    visuals.panel_fill = palette.background;
    visuals.window_fill = palette.surface;
    visuals.extreme_bg_color = palette.surface;
    visuals.faint_bg_color = palette.background;
    visuals.override_text_color = None;
    visuals.hyperlink_color = palette.ink;
    visuals.selection.bg_fill = palette.line;
    visuals.selection.stroke = Stroke::new(1.5_f32, palette.ink);
    visuals.text_cursor.stroke = Stroke::new(2.0_f32, palette.ink);

    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, palette.line);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, palette.ink);
    widgets.noninteractive.corner_radius = radius;
    for (state, border) in [
        (&mut widgets.inactive, palette.line),
        (&mut widgets.hovered, palette.muted),
        (&mut widgets.active, palette.ink),
        (&mut widgets.open, palette.muted),
    ] {
        state.bg_fill = palette.surface;
        state.weak_bg_fill = palette.surface;
        state.bg_stroke = Stroke::new(1.0_f32, border);
        state.fg_stroke = Stroke::new(1.5_f32, palette.ink);
        state.corner_radius = radius;
        state.expansion = 0.0;
    }
    visuals
}

/// Main action of a view: filled with the ink colour.
pub(crate) fn primary_button(ui: &egui::Ui, text: &str) -> egui::Button<'static> {
    let palette = Palette::of(ui);
    egui::Button::new(egui::RichText::new(text).color(palette.on_ink)).fill(palette.ink)
}

/// The panel that holds a result.
pub(crate) fn result_frame(ui: &egui::Ui) -> egui::Frame {
    let palette = Palette::of(ui);
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.line))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(20))
}

/// Small heading inside a result.
pub(crate) fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(6.0);
    ui.label(egui::RichText::new(title).text_style(TextStyle::Heading));
}

/// Secondary text.
pub(crate) fn muted(ui: &egui::Ui, text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).color(Palette::of(ui).muted)
}

/// A tab: its name, with a line under the selected one. The line under the
/// whole row is drawn by the caller's layout spacing, not here.
pub(crate) fn tab(ui: &mut egui::Ui, name: &str, selected: bool) -> egui::Response {
    let palette = Palette::of(ui);
    let text = if selected {
        egui::RichText::new(name)
            .family(semibold())
            .color(palette.ink)
    } else {
        egui::RichText::new(name).color(palette.muted)
    };
    let response = ui.add(egui::Button::new(text).frame(false));
    if selected {
        let rect = response.rect;
        ui.painter().line_segment(
            [
                egui::pos2(rect.left() + 4.0, rect.bottom() + 2.0),
                egui::pos2(rect.right() - 4.0, rect.bottom() + 2.0),
            ],
            Stroke::new(2.5_f32, palette.ink),
        );
    }
    response
}

/// A context styled like the application, for tests.
#[cfg(test)]
pub(crate) fn test_context() -> egui::Context {
    let context = egui::Context::default();
    install(&context);
    context
}
