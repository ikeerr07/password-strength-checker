use std::path::Path;

use eframe::egui;
use password_strength_checker::{
    AuditReport, BreachStatus, ExportFormat, PasswordAnalysis, PolicyResult,
};

#[derive(Default)]
pub(super) struct ExportForm {
    format: ExportFormat,
    destination: String,
    feedback: Option<String>,
}

impl ExportForm {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        analysis: &PasswordAnalysis,
        policy: Option<&PolicyResult>,
    ) {
        ui.collapsing("Export audit report", |ui| {
            let previous_format = self.format;
            egui::ComboBox::from_label("Format")
                .selected_text(self.format.to_string())
                .show_ui(ui, |ui| {
                    for format in ExportFormat::ALL {
                        ui.selectable_value(&mut self.format, format, format.to_string());
                    }
                });

            let label = ui.label("Destination file");
            let input = ui
                .add(
                    egui::TextEdit::singleline(&mut self.destination)
                        .hint_text(format!("audit.{}", self.format.extension())),
                )
                .labelled_by(label.id);
            if input.changed() || self.format != previous_format {
                self.feedback = None;
            }

            let destination = self.destination.trim();
            if ui
                .add_enabled(!destination.is_empty(), egui::Button::new("Export report"))
                .clicked()
            {
                let report = AuditReport::new(analysis, BreachStatus::Skipped, policy);
                self.feedback = Some(match report.save(self.format, Path::new(destination)) {
                    Ok(()) => "Audit report saved.".to_owned(),
                    Err(error) => format!("Could not save the audit report: {error}"),
                });
            }

            if let Some(feedback) = &self.feedback {
                ui.label(feedback);
            }
        });
    }

    pub(super) fn clear_feedback(&mut self) {
        self.feedback = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape};

    fn frame(
        form: &mut ExportForm,
        context: &egui::Context,
        events: Vec<Event>,
    ) -> egui::FullOutput {
        context.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(560.0, 530.0))),
                events,
                ..Default::default()
            },
            |context| {
                egui::CentralPanel::default().show(context, |ui| {
                    form.show(
                        ui,
                        &password_strength_checker::evaluate("Ficticio!57"),
                        None,
                    );
                });
            },
        )
    }

    fn click_label(output: egui::FullOutput, label: &str) -> Vec<Event> {
        let position = output
            .shapes
            .into_iter()
            .find_map(|shape| match shape.shape {
                Shape::Text(text) if text.galley.job.text == label => {
                    Some(text.pos + text.galley.size() / 2.0)
                }
                _ => None,
            })
            .expect("rendered control label");
        let mut events = vec![Event::PointerMoved(position)];
        events.extend([true, false].map(|pressed| Event::PointerButton {
            pos: position,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        }));
        events
    }

    #[test]
    fn exporting_from_the_form_writes_selected_format_to_new_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.md");
        let mut form = ExportForm {
            destination: path.to_str().unwrap().to_owned(),
            format: ExportFormat::Markdown,
            ..Default::default()
        };
        let context = egui::Context::default();
        context.style_mut(|style| style.animation_time = 0.0);
        let closed = frame(&mut form, &context, vec![]);
        frame(
            &mut form,
            &context,
            click_label(closed, "Export audit report"),
        );
        let open = frame(&mut form, &context, vec![]);
        frame(&mut form, &context, click_label(open, "Export report"));

        let report = std::fs::read_to_string(path).unwrap();
        assert!(report.starts_with("# Password Security Audit"));
        assert!(report.contains("Breach status** · Not checked"));
        assert!(!report.contains("Ficticio!57"));
    }
}
