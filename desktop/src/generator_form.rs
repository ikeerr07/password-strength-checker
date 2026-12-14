use eframe::egui;
use password_strength_checker::{generate, GenerateOptions, LENGTH_RANGE};
use secrecy::{ExposeSecret, SecretBox};

#[derive(Default)]
pub(super) struct GeneratorForm {
    options: GenerateOptions,
    password: Option<SecretBox<String>>,
    show_password: bool,
    feedback: Option<String>,
}

impl GeneratorForm {
    pub(super) fn show(&mut self, ui: &mut egui::Ui) {
        ui.heading("Generate a password");
        ui.add_space(12.0);

        let previous_options = self.options;
        let label = ui.label("Password length");
        ui.add(egui::Slider::new(&mut self.options.length, LENGTH_RANGE))
            .labelled_by(label.id);
        ui.checkbox(&mut self.options.include_symbols, "Include symbols");
        if self.options != previous_options {
            self.clear();
        }

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Generate password").clicked() {
                self.generate();
            }
            if ui
                .add_enabled(self.password.is_some(), egui::Button::new("Copy password"))
                .clicked()
            {
                if let Some(password) = self.password.take() {
                    ui.ctx().copy_text(password.expose_secret().to_owned());
                    self.show_password = false;
                    self.feedback = Some("Password copied.".into());
                }
            }
        });

        if let Some(password) = &self.password {
            ui.add_space(8.0);
            ui.label("Generated password");
            let shown;
            let text = if self.show_password {
                password.expose_secret().as_str()
            } else {
                shown = "•".repeat(password.expose_secret().len());
                &shown
            };
            ui.add(egui::Label::new(egui::RichText::new(text).monospace()).selectable(false));
            if ui
                .checkbox(&mut self.show_password, "Show generated password")
                .changed()
            {
                ui.ctx().request_repaint();
            }
        }
        if let Some(feedback) = &self.feedback {
            ui.label(feedback);
        }
    }

    pub(super) fn clear(&mut self) {
        self.password = None;
        self.show_password = false;
        self.feedback = None;
    }

    fn generate(&mut self) {
        self.clear();
        match generate(self.options) {
            Ok(password) => {
                self.password = Some(password);
                self.feedback = None;
            }
            Err(error) => {
                self.password = None;
                self.feedback = Some(error.to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape};

    fn frame(
        form: &mut GeneratorForm,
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
                egui::CentralPanel::default().show(context, |ui| form.show(ui));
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
    fn generates_with_the_selected_options_and_copies_only_on_request() {
        let mut form = GeneratorForm {
            options: GenerateOptions {
                length: 32,
                include_symbols: false,
            },
            ..Default::default()
        };
        let context = egui::Context::default();
        let initial = frame(&mut form, &context, vec![]);
        let generated = frame(
            &mut form,
            &context,
            click_label(initial, "Generate password"),
        );
        let password = form.password.as_ref().unwrap().expose_secret().to_owned();
        assert_eq!(password.len(), 32);
        assert!(password.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert!(generated.platform_output.commands.is_empty());

        let idle = frame(&mut form, &context, vec![]);
        let copied = frame(&mut form, &context, click_label(idle, "Copy password"));
        assert!(copied
            .platform_output
            .commands
            .contains(&egui::OutputCommand::CopyText(password)));
        assert!(form.password.is_none());
    }
}
