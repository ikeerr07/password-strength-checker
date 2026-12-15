use eframe::egui;
use password_strength_checker::notices;

use crate::theme;

#[cfg(not(feature = "enterprise"))]
const EDITION: &str = "Community edition, licensed under the Apache License 2.0.";
#[cfg(feature = "enterprise")]
const EDITION: &str = "Enterprise edition. The enterprise features are licensed under \
    the commercial licence below; the rest under the Apache License 2.0.";

/// Licences of the bundled Atkinson Hyperlegible fonts (SIL OFL 1.1).
const FONT_LICENCES: &str = concat!(
    include_str!("../assets/fonts/OFL-AtkinsonHyperlegibleNext.txt"),
    "\n\n",
    include_str!("../assets/fonts/OFL-AtkinsonHyperlegibleMono.txt"),
);

/// About tab: edition, breach data credit, licences and third-party notices.
pub(super) struct About {
    /// Title and lines of each text, split once because the notices are long.
    texts: Vec<(&'static str, Vec<&'static str>)>,
    privacy: Vec<&'static str>,
}

impl Default for About {
    fn default() -> Self {
        let mut texts = Vec::new();
        #[cfg(feature = "enterprise")]
        texts.push(("Enterprise licence", password_strength_enterprise::LICENSE));
        texts.extend([
            ("Apache License 2.0", notices::LICENSE),
            ("Notices and data sources", notices::NOTICE),
            ("Third-party licences", notices::THIRD_PARTY_NOTICES),
            ("Fonts", FONT_LICENCES),
        ]);
        Self {
            privacy: notices::PRIVACY.lines().collect(),
            texts: texts
                .into_iter()
                .map(|(title, text)| (title, text.lines().collect()))
                .collect(),
        }
    }
}

impl About {
    pub(super) fn show(&self, ui: &mut egui::Ui) {
        theme::section(ui, &format!("Version {}", env!("CARGO_PKG_VERSION")));
        ui.label(EDITION);
        ui.add_space(12.0);
        theme::section(ui, "Breach data");
        ui.label(
            "The optional breach check uses Pwned Passwords by Have I Been Pwned. \
             Only the first five characters of the password's SHA-1 hash are sent, \
             and only when you select Analyze and check breaches.",
        );
        ui.hyperlink("https://haveibeenpwned.com/Passwords");
        ui.add_space(12.0);
        theme::section(ui, "Privacy");
        ui.label(
            "Passwords are analysed on this device and are never stored or sent. \
             The application sends no telemetry or analytics.",
        );
        collapsed_text(ui, "Privacy policy", &self.privacy);
        ui.add_space(12.0);
        theme::section(ui, "Licences");
        for (title, lines) in &self.texts {
            collapsed_text(ui, title, lines);
        }
    }
}

/// A long text, collapsed by default; when open, only the visible lines are laid out.
fn collapsed_text(ui: &mut egui::Ui, title: &str, lines: &[&str]) {
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
    egui::CollapsingHeader::new(title).show(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt(title)
            .max_height(320.0)
            .auto_shrink([false, true])
            .show_rows(ui, row_height, lines.len(), |ui, rows| {
                for line in &lines[rows] {
                    ui.monospace(*line);
                }
            });
    });
}
