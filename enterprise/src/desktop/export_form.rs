use std::path::PathBuf;

use eframe::egui;
use password_strength_checker::{BreachStatus, PasswordAnalysis};

use crate::{AuditReport, ExportFormat, PolicyResult};

#[derive(Default)]
pub(crate) struct ExportForm {
    format: ExportFormat,
    feedback: Option<String>,
}

impl ExportForm {
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        analysis: &PasswordAnalysis,
        policy: Option<&PolicyResult>,
        breach: BreachStatus,
        parent: Option<&eframe::Frame>,
    ) {
        self.show_with_picker(ui, analysis, policy, breach, |format| {
            super::file_dialog(parent)
                .set_title("Save audit report")
                .set_file_name(format!("audit.{}", format.extension()))
                .add_filter(format.to_string(), &[format.extension()])
                .save_file()
        });
    }

    fn show_with_picker(
        &mut self,
        ui: &mut egui::Ui,
        analysis: &PasswordAnalysis,
        policy: Option<&PolicyResult>,
        breach: BreachStatus,
        pick_path: impl FnOnce(ExportFormat) -> Option<PathBuf>,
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
            if self.format != previous_format {
                self.clear_feedback();
            }

            if ui.button("Save report…").clicked() {
                if let Some(mut destination) = pick_path(self.format) {
                    let extension = self.format.extension();
                    if !destination
                        .extension()
                        .is_some_and(|value| value.eq_ignore_ascii_case(extension))
                    {
                        destination.set_extension(extension);
                    }
                    let report = AuditReport::new(analysis, breach, policy);
                    self.feedback = Some(match report.save(self.format, &destination) {
                        Ok(()) => format!("Saved: {}", destination.display()),
                        Err(error) => format!("Could not save the audit report: {error}"),
                    });
                }
            }
            if let Some(feedback) = &self.feedback {
                ui.label(feedback);
            }
        });
    }

    pub(crate) fn clear_feedback(&mut self) {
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
        destination: Option<PathBuf>,
    ) -> egui::FullOutput {
        let mut destination = destination;
        context.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(560.0, 530.0))),
                events,
                ..Default::default()
            },
            |context| {
                egui::CentralPanel::default().show(context, |ui| {
                    form.show_with_picker(
                        ui,
                        &password_strength_checker::evaluate("Ficticio!57"),
                        None,
                        BreachStatus::NoMatch,
                        |_| destination.take(),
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
    fn saving_selects_the_extension_and_includes_the_breach_result() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit");
        let mut form = ExportForm {
            format: ExportFormat::Markdown,
            ..Default::default()
        };
        let context = egui::Context::default();
        context.style_mut(|style| style.animation_time = 0.0);
        let closed = frame(&mut form, &context, vec![], None);
        frame(
            &mut form,
            &context,
            click_label(closed, "Export audit report"),
            None,
        );

        let open = frame(&mut form, &context, vec![], None);
        frame(&mut form, &context, click_label(open, "Save report…"), None);
        assert!(form.feedback.is_none());
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);

        let open = frame(&mut form, &context, vec![], None);
        frame(
            &mut form,
            &context,
            click_label(open, "Save report…"),
            Some(path.clone()),
        );

        let report = std::fs::read_to_string(path.with_extension("md")).unwrap();
        assert!(report.starts_with("# Password Security Audit"));
        assert!(report.contains("Breach status** · No match in dataset"));
        assert!(!report.contains("Ficticio!57"));
    }
}
