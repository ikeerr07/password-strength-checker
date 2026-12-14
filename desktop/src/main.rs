use eframe::egui;
use password_strength_checker::{
    evaluate_with_personal_info, PasswordAnalysis, PersonalInfo, SecurityStatus,
};

const WINDOW_TITLE: &str = "Password Strength Checker";

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([560.0, 610.0])
            .with_min_inner_size([360.0, 380.0]),
        ..Default::default()
    };
    eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(|context| {
            let mut visuals = egui::Visuals::dark();
            visuals.panel_fill = egui::Color32::from_rgb(21, 25, 30);
            context.egui_ctx.set_visuals(visuals);
            Ok(Box::<PasswordApp>::default())
        }),
    )
}

#[derive(Default)]
struct PasswordApp {
    password: String,
    show_password: bool,
    analysis: Option<PasswordAnalysis>,
    personal_info: PersonalInfo,
    initial_focus_set: bool,
}

impl eframe::App for PasswordApp {
    fn update(&mut self, context: &egui::Context, _frame: &mut eframe::Frame) {
        self.show(context);
    }
}

impl PasswordApp {
    fn show(&mut self, context: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&context.style()).inner_margin(24))
            .show(context, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.heading(WINDOW_TITLE);
                    ui.add_space(20.0);
                    self.show_password_input(ui);
                    self.show_personal_info_inputs(ui);
                    ui.add_space(16.0);
                    ui.separator();
                    ui.add_space(12.0);

                    if let Some(analysis) = &self.analysis {
                        show_analysis(ui, analysis);
                    } else if self.password.is_empty() {
                        ui.label("Enter a password to see its estimated strength.");
                    } else {
                        ui.label("Select Analyze or press Enter to see the result.");
                    }
                });
            });
    }

    fn show_password_input(&mut self, ui: &mut egui::Ui) {
        let label = ui.label(egui::RichText::new("Password").strong());
        let field = ui
            .add_sized(
                [ui.available_width(), 38.0],
                egui::TextEdit::singleline(&mut self.password)
                    .password(!self.show_password)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Enter a password")
                    .margin(egui::Margin::symmetric(10, 8)),
            )
            .labelled_by(label.id);

        if !self.initial_focus_set {
            field.request_focus();
            self.initial_focus_set = true;
        }
        if field.changed() {
            self.analysis = None;
        }
        let enter = field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));

        if enter {
            field.request_focus();
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .checkbox(&mut self.show_password, "Show password")
                .changed()
            {
                ui.ctx().request_repaint();
            }
            let analyze = ui.add_enabled(!self.password.is_empty(), egui::Button::new("Analyze"));
            if !self.password.is_empty() && (analyze.clicked() || enter) {
                self.analysis = Some(evaluate_with_personal_info(
                    &self.password,
                    &self.personal_info,
                ));
            }
        });
    }
    fn show_personal_info_inputs(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("Personal information (optional)", |ui| {
            for (name, value) in [
                ("Name and surnames", &mut self.personal_info.name),
                (
                    "Birth date (YYYY-MM-DD or DD-MM-YYYY)",
                    &mut self.personal_info.birth_date,
                ),
                ("Username", &mut self.personal_info.username),
                ("Email address", &mut self.personal_info.email),
            ] {
                let label = ui.label(name);
                let field = ui
                    .add(egui::TextEdit::singleline(value).password(true))
                    .labelled_by(label.id);
                if field.changed() {
                    self.analysis = None;
                }
            }
        });
    }
}

fn show_analysis(ui: &mut egui::Ui, analysis: &PasswordAnalysis) {
    let (label, color) = match analysis.security.status {
        SecurityStatus::VeryWeak => ("Very weak", egui::Color32::from_rgb(239, 119, 124)),
        SecurityStatus::Weak => ("Weak", egui::Color32::from_rgb(242, 151, 110)),
        SecurityStatus::Moderate => ("Moderate", egui::Color32::from_rgb(235, 198, 102)),
        SecurityStatus::Strong => ("Strong", egui::Color32::from_rgb(107, 196, 179)),
        SecurityStatus::VeryStrong => ("Very strong", egui::Color32::from_rgb(96, 216, 174)),
    };
    ui.heading(format!("{label} · {}/100", analysis.security.score));
    ui.add_space(4.0);
    ui.add(
        egui::ProgressBar::new(analysis.security.score as f32 / 100.0)
            .fill(color)
            .desired_height(8.0),
    );

    ui.add_space(12.0);
    ui.label(egui::RichText::new("Entropy Analysis").strong());
    ui.monospace(analysis.entropy.to_string());
    ui.small("Model estimate. Actual entropy depends on how the password was chosen.");

    ui.add_space(18.0);
    ui.label(egui::RichText::new("Detected patterns").strong());
    if analysis.patterns.patterns_detected.is_empty() {
        ui.label("No predictable patterns detected.");
    } else {
        for rule in &analysis.patterns.patterns_detected {
            ui.label(format!("• {}", rule.label));
        }
    }

    ui.add_space(12.0);
    ui.label(egui::RichText::new("Personal information").strong());
    ui.label(analysis.personal_info.to_string());

    ui.add_space(12.0);
    ui.label(egui::RichText::new("Recommendations").strong());
    for recommendation in &analysis.security.recommendations {
        ui.label(format!("• {recommendation}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Key, Modifiers};
    use password_strength_checker::evaluate;

    fn frame(app: &mut PasswordApp, context: &egui::Context, events: Vec<Event>) -> Vec<String> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(560.0, 610.0),
            )),
            events,
            ..Default::default()
        };
        context
            .run(input, |context| app.show(context))
            .shapes
            .into_iter()
            .filter_map(|shape| match shape.shape {
                egui::Shape::Text(text) => Some(text.galley.job.text.clone()),
                _ => None,
            })
            .collect()
    }

    fn key(key: Key) -> Vec<Event> {
        [true, false]
            .into_iter()
            .map(|pressed| Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers: Modifiers::NONE,
            })
            .collect()
    }

    #[test]
    fn keyboard_analysis_uses_the_shared_result_and_edits_clear_it() {
        let mut app = PasswordApp::default();
        let context = egui::Context::default();
        let initial = frame(&mut app, &context, vec![]);
        assert!(initial
            .iter()
            .any(|text| text.starts_with("Enter a password to see")));

        let password = "Password1234!";
        let masked = frame(&mut app, &context, vec![Event::Text(password.to_owned())]);
        assert_eq!(app.password, password);
        assert!(masked.iter().all(|text| !text.contains(password)));

        let result = frame(&mut app, &context, key(Key::Enter));
        let expected = evaluate(password);
        let displayed_score = format!("{}/100", expected.security.score);
        assert!(result.iter().any(|text| text.ends_with(&displayed_score)));
        assert!(result.iter().any(|text| text == "Entropy Analysis"));
        assert!(result.contains(&expected.entropy.to_string()));
        for rule in expected.patterns.patterns_detected {
            assert!(result.iter().any(|text| text.ends_with(rule.label)));
        }
        assert!(result.iter().all(|text| !text.contains(password)));

        let edited = frame(&mut app, &context, vec![Event::Text("x".to_owned())]);
        assert!(app.analysis.is_none());
        assert!(edited.iter().any(|text| text.starts_with("Select Analyze")));
    }

    #[test]
    fn keyboard_can_toggle_password_visibility() {
        let mut app = PasswordApp::default();
        let context = egui::Context::default();
        frame(&mut app, &context, vec![]);
        let password = "zK9*Xf2!";
        frame(&mut app, &context, vec![Event::Text(password.to_owned())]);

        frame(&mut app, &context, key(Key::Tab));
        frame(&mut app, &context, key(Key::Space));
        let visible = frame(&mut app, &context, vec![]);
        assert!(app.show_password);
        assert!(visible.iter().any(|text| text.contains(password)));

        frame(&mut app, &context, key(Key::Space));
        let hidden = frame(&mut app, &context, vec![]);
        assert!(!app.show_password);
        assert!(hidden.iter().all(|text| !text.contains(password)));
    }
}
