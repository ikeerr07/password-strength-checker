use eframe::egui;
use password_strength_checker::password_check::{evaluate, PasswordAnalysis};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Password Strength Checker")
            .with_inner_size([560.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Password Strength Checker",
        options,
        Box::new(|_cc| Ok(Box::new(StrengthApp::default()))),
    )
}

#[derive(Default)]
struct StrengthApp {
    password: String,
    show_password: bool,
    analysis: Option<PasswordAnalysis>,
}

impl StrengthApp {
    fn analyze(&mut self) {
        // An empty field has no result. The password itself is never stored in the analysis.
        self.analysis = (!self.password.is_empty()).then(|| evaluate(&self.password));
    }
}

impl eframe::App for StrengthApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Password Strength Checker");
            ui.add_space(8.0);
            ui.label("Contraseña:");
            ui.horizontal(|ui| {
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(!self.show_password)
                        .desired_width(380.0),
                );
                ui.checkbox(&mut self.show_password, "Mostrar");
                let analyze_clicked = ui.button("Analizar").clicked();
                if response.changed() {
                    self.analysis = None;
                }
                let submitted =
                    response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if submitted {
                    response.request_focus();
                }
                if analyze_clicked || submitted {
                    self.analyze();
                }
            });

            ui.add_space(8.0);
            if let Some(analysis) = &self.analysis {
                show_analysis(ui, analysis);
            } else if self.password.is_empty() {
                ui.label("Campo vacío: escribe una contraseña para analizarla.");
            } else {
                ui.label("Pulsa Analizar o Enter para evaluar la contraseña.");
            }

            ui.add_space(12.0);
            ui.label(
                "Estimación local y heurística: no consulta filtraciones ni mide entropía. \
                 La contraseña no se guarda ni se muestra.",
            );
        });
    }
}

fn show_analysis(ui: &mut egui::Ui, analysis: &PasswordAnalysis) {
    let security = &analysis.security;
    ui.separator();
    ui.label(format!("Puntuación: {}/100", security.score));
    ui.add(egui::ProgressBar::new(security.score.min(100) as f32 / 100.0));
    ui.label(format!("Nivel estimado: {:?}", security.status));

    ui.add_space(6.0);
    ui.label(egui::RichText::new("Patrones detectados:").strong());
    if analysis.patterns.patterns_detected.is_empty() {
        ui.label("Ninguno");
    } else {
        for rule in &analysis.patterns.patterns_detected {
            ui.label(format!("- {}", rule.label));
        }
    }

    ui.add_space(6.0);
    ui.label(egui::RichText::new("Recomendaciones:").strong());
    for recommendation in &security.recommendations {
        ui.label(format!("- {}", recommendation));
    }
}
