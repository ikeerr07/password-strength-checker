// Release builds on Windows open only the window, without a console.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod about;
mod breach_check;
mod generator_form;
mod masked_input;

use eframe::egui;
use password_strength_checker::{
    evaluate_with_personal_info, BreachQuery, PasswordAnalysis, PersonalInfo, SecurityStatus,
};
#[cfg(feature = "enterprise")]
use password_strength_enterprise::desktop::EnterprisePanel;

use secrecy::{ExposeSecret, SecretBox};

use masked_input::MaskedInput;

#[cfg(not(feature = "enterprise"))]
const WINDOW_TITLE: &str = "Password Strength Checker";
#[cfg(feature = "enterprise")]
const WINDOW_TITLE: &str = "Password Strength Checker Enterprise";

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([600.0, 740.0])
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

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
enum Tab {
    #[default]
    Analyze,
    Generate,
    About,
}

#[derive(Default)]
struct PasswordApp {
    tab: Tab,
    password: SecretBox<String>,
    show_password: bool,
    analysis: Option<PasswordAnalysis>,
    personal_info: PersonalInfo,
    initial_focus_set: bool,
    breach_check: breach_check::BreachCheck,
    #[cfg(feature = "enterprise")]
    enterprise: EnterprisePanel,
    generator_form: generator_form::GeneratorForm,
    about: about::About,
}

impl eframe::App for PasswordApp {
    fn update(&mut self, context: &egui::Context, frame: &mut eframe::Frame) {
        self.show(context, Some(frame));
    }
}

impl PasswordApp {
    fn show(&mut self, context: &egui::Context, parent: Option<&eframe::Frame>) {
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&context.style()).inner_margin(24))
            .show(context, |ui| {
                ui.heading(WINDOW_TITLE);
                ui.add_space(12.0);
                let previous_tab = self.tab;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.tab, Tab::Analyze, "Analyze");
                    ui.selectable_value(&mut self.tab, Tab::Generate, "Generate");
                    ui.selectable_value(&mut self.tab, Tab::About, "About");
                });
                if previous_tab != self.tab {
                    match self.tab {
                        Tab::Analyze => {
                            self.initial_focus_set = false;
                            self.generator_form.clear();
                        }
                        Tab::Generate => self.clear_inputs(),
                        Tab::About => {
                            self.clear_inputs();
                            self.generator_form.clear();
                        }
                    }
                }
                ui.separator();
                ui.add_space(10.0);
                egui::ScrollArea::vertical()
                    .id_salt(self.tab)
                    .show(ui, |ui| match self.tab {
                        Tab::Analyze => self.show_analyzer(ui, parent),
                        Tab::Generate => self.generator_form.show(ui),
                        Tab::About => self.about.show(ui),
                    });
            });
    }

    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    fn show_analyzer(&mut self, ui: &mut egui::Ui, parent: Option<&eframe::Frame>) {
        self.show_password_input(ui);
        self.show_personal_info_inputs(ui);
        #[cfg(feature = "enterprise")]
        self.enterprise.show_policy_input(ui, parent);
        ui.add_space(16.0);
        ui.separator();
        ui.add_space(12.0);

        if let Some(analysis) = &self.analysis {
            #[cfg(feature = "enterprise")]
            let policy = self.enterprise.policy_summary(analysis);
            #[cfg(not(feature = "enterprise"))]
            let policy = None;
            show_analysis(ui, analysis, policy, &mut self.breach_check);
            #[cfg(feature = "enterprise")]
            {
                ui.add_space(12.0);
                ui.add_enabled_ui(!self.breach_check.is_pending(), |ui| {
                    self.enterprise
                        .show_export(ui, analysis, self.breach_check.status(), parent);
                });
            }
        } else if self.password.expose_secret().is_empty() {
            ui.label("Enter a password to see its estimated strength.");
        } else {
            ui.label("Select Analyze or press Enter to see the result.");
        }
    }

    fn show_password_input(&mut self, ui: &mut egui::Ui) {
        let label = ui.label(egui::RichText::new("Password").strong());
        let mut input = MaskedInput::new(&mut self.password);
        let field = ui
            .add_sized(
                [ui.available_width(), 38.0],
                egui::TextEdit::singleline(&mut input)
                    .password(true)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Enter a password")
                    .margin(egui::Margin::symmetric(10, 8)),
            )
            .labelled_by(label.id);

        if !self.initial_focus_set {
            field.request_focus();
            self.initial_focus_set = true;
        }
        if input.edited {
            self.analysis = None;
            self.breach_check = breach_check::BreachCheck::default();
        }
        let enter = field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
        if enter {
            field.request_focus();
        }

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.show_password, "Show password");
            let has_input = !self.password.expose_secret().is_empty();
            let analyze = ui.add_enabled(has_input, egui::Button::new("Analyze"));
            let check = ui
                .add_enabled(has_input, egui::Button::new("Analyze & check breaches"))
                .on_hover_text(
                    "Optional HTTPS lookup. Only five characters of the password hash are sent.",
                );
            if has_input && (analyze.clicked() || check.clicked() || enter) {
                self.analyze(check.clicked(), ui.ctx());
            }
        });
        if self.show_password && !self.password.expose_secret().is_empty() {
            ui.add(
                egui::Label::new(egui::RichText::new(self.password.expose_secret()).monospace())
                    .selectable(false),
            );
        }
    }

    fn clear_inputs(&mut self) {
        self.password = SecretBox::default();
        self.personal_info = PersonalInfo::default();
        self.show_password = false;
    }

    fn analyze(&mut self, check_breaches: bool, context: &egui::Context) {
        let password = self.password.expose_secret();
        let analysis = evaluate_with_personal_info(password, &self.personal_info);
        let query = check_breaches.then(|| BreachQuery::new(password));
        self.clear_inputs();

        #[cfg(feature = "enterprise")]
        self.enterprise.clear_feedback();
        self.analysis = Some(analysis);
        self.breach_check = breach_check::BreachCheck::default();
        if let Some(query) = query {
            self.breach_check.start(query, context);
        }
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
                let mut input = MaskedInput::new(value);
                ui.add(egui::TextEdit::singleline(&mut input).password(true))
                    .labelled_by(label.id);
                if input.edited {
                    self.analysis = None;
                }
            }
        });
    }
}

fn show_analysis(
    ui: &mut egui::Ui,
    analysis: &PasswordAnalysis,
    policy: Option<String>,
    breach_check: &mut breach_check::BreachCheck,
) {
    let color = match analysis.security.status {
        SecurityStatus::VeryWeak => egui::Color32::from_rgb(239, 119, 124),
        SecurityStatus::Weak => egui::Color32::from_rgb(242, 151, 110),
        SecurityStatus::Fair => egui::Color32::from_rgb(235, 198, 102),
        SecurityStatus::Strong => egui::Color32::from_rgb(107, 196, 179),
        SecurityStatus::VeryStrong => egui::Color32::from_rgb(96, 216, 174),
    };
    ui.heading(format!(
        "{} · {}/100",
        analysis.security.status, analysis.security.score
    ));
    ui.add_space(4.0);
    ui.add(
        egui::ProgressBar::new(analysis.security.score as f32 / 100.0)
            .fill(color)
            .desired_height(8.0),
    );

    ui.add_space(12.0);
    if let Some(policy) = policy {
        ui.label(policy);
        ui.add_space(12.0);
    }
    breach_check.show(ui);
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
            .run(input, |context| app.show(context, None))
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
        assert_eq!(app.password.expose_secret(), password);
        app.personal_info.name = Box::new(String::from("FictionalName")).into();
        assert!(masked.iter().all(|text| !text.contains(password)));

        let result = frame(&mut app, &context, key(Key::Enter));
        let expected = evaluate(password);
        let strength = format!(
            "{} · {}/100",
            expected.security.status, expected.security.score
        );
        assert!(result.contains(&strength));
        assert!(result.iter().any(|text| text == "Entropy Analysis"));
        assert!(result.contains(&expected.entropy.to_string()));
        for rule in expected.patterns.patterns_detected {
            assert!(result.iter().any(|text| text.ends_with(rule.label)));
        }
        assert!(result.iter().all(|text| !text.contains(password)));
        assert!(app.password.expose_secret().is_empty());
        assert!(app.personal_info.name.expose_secret().is_empty());

        let edited = frame(&mut app, &context, vec![Event::Text("x".to_owned())]);
        assert!(app.analysis.is_none());
        assert!(edited.iter().any(|text| text.starts_with("Select Analyze")));
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn loaded_policy_displays_its_result_alongside_the_strength() {
        let password = "luna cobre tilo musgo";
        let analysis = evaluate(password);
        let strength = format!("{}/100", analysis.security.score);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("team-policy.toml");
        std::fs::write(&path, "[password_policy]\nmin_uppercase = 1").unwrap();
        let mut app = PasswordApp {
            analysis: Some(analysis),
            ..Default::default()
        };
        app.enterprise.load_policy(path);
        let report = frame(&mut app, &egui::Context::default(), vec![]);
        assert!(report.iter().any(|text| text.ends_with(&strength)));
        assert!(report
            .iter()
            .any(|text| text.starts_with("Security policy: FAILED")));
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

    #[test]
    fn about_tab_credits_pwned_passwords_and_clears_the_password() {
        let mut app = PasswordApp::default();
        let context = egui::Context::default();
        frame(&mut app, &context, vec![]);
        frame(&mut app, &context, vec![Event::Text("zK9*Xf2!".to_owned())]);
        assert!(!app.password.expose_secret().is_empty());

        let tab = context
            .run(egui::RawInput::default(), |context| app.show(context, None))
            .shapes
            .into_iter()
            .find_map(|shape| match shape.shape {
                egui::Shape::Text(text) if text.galley.job.text == "About" => {
                    Some(text.pos + text.galley.size() / 2.0)
                }
                _ => None,
            })
            .expect("About tab");
        let mut click = vec![Event::PointerMoved(tab)];
        click.extend([true, false].map(|pressed| Event::PointerButton {
            pos: tab,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        }));
        frame(&mut app, &context, click);
        assert!(app.tab == Tab::About);
        assert!(app.password.expose_secret().is_empty());

        let about = frame(&mut app, &context, vec![]);
        assert!(about.iter().any(|text| text.contains("Pwned Passwords")));
        assert!(about.iter().any(|text| text == "Third-party licences"));
    }
}
