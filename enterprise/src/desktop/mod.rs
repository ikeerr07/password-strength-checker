//! Security policy and report export controls for the desktop application.

mod export_form;

use std::path::PathBuf;

use eframe::egui;
use password_strength_checker::{BreachStatus, PasswordAnalysis};

use crate::PasswordPolicy;
use export_form::ExportForm;

struct LoadedPolicy {
    path: PathBuf,
    policy: PasswordPolicy,
}

/// Enterprise controls shown in the analysis tab.
#[derive(Default)]
pub struct EnterprisePanel {
    policy: Option<LoadedPolicy>,
    policy_error: Option<String>,
    export_form: ExportForm,
}

impl EnterprisePanel {
    /// Shows the controls to open and clear a TOML policy.
    pub fn show_policy_input(&mut self, ui: &mut egui::Ui, parent: Option<&eframe::Frame>) {
        ui.collapsing("Security policy (optional)", |ui| {
            ui.horizontal(|ui| {
                if ui.button("Open policy…").clicked() {
                    if let Some(path) = file_dialog(parent)
                        .set_title("Open a password policy")
                        .add_filter("TOML policy", &["toml"])
                        .pick_file()
                    {
                        self.load_policy(path);
                    }
                }
                if ui
                    .add_enabled(self.policy.is_some(), egui::Button::new("Clear policy"))
                    .clicked()
                {
                    self.policy = None;
                    self.policy_error = None;
                    self.export_form.clear_feedback();
                }
            });
            if let Some(loaded) = &self.policy {
                ui.label(format!("Loaded: {}", loaded.path.display()));
            }
            if let Some(message) = &self.policy_error {
                ui.label(message);
            }
        });
    }

    /// Loads a TOML policy, keeping the previous one if the file is invalid.
    pub fn load_policy(&mut self, path: PathBuf) {
        match PasswordPolicy::load(&path) {
            Ok(policy) => {
                self.policy = Some(LoadedPolicy { path, policy });
                self.policy_error = None;
                self.export_form.clear_feedback();
            }
            Err(message) => self.policy_error = Some(message),
        }
    }

    /// Result of the loaded policy for `analysis`, ready to display.
    pub fn policy_summary(&self, analysis: &PasswordAnalysis) -> Option<String> {
        self.policy
            .as_ref()
            .map(|loaded| loaded.policy.evaluate(analysis).to_string())
    }

    /// Shows the report export controls for `analysis`.
    pub fn show_export(
        &mut self,
        ui: &mut egui::Ui,
        analysis: &PasswordAnalysis,
        breach: BreachStatus,
        parent: Option<&eframe::Frame>,
    ) {
        let policy = self
            .policy
            .as_ref()
            .map(|loaded| loaded.policy.evaluate(analysis));
        self.export_form
            .show(ui, analysis, policy.as_ref(), breach, parent);
    }

    /// Clears the export message after a new analysis.
    pub fn clear_feedback(&mut self) {
        self.export_form.clear_feedback();
    }
}

fn file_dialog(parent: Option<&eframe::Frame>) -> rfd::FileDialog {
    let dialog = rfd::FileDialog::new();
    if let Some(parent) = parent {
        dialog.set_parent(parent)
    } else {
        dialog
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use password_strength_checker::evaluate;

    #[test]
    fn loaded_policy_is_summarised_and_invalid_files_keep_the_previous_one() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("team-policy.toml");
        std::fs::write(&path, "[password_policy]\nmin_uppercase = 1").unwrap();
        let analysis = evaluate("luna cobre tilo musgo");

        let mut panel = EnterprisePanel::default();
        assert_eq!(panel.policy_summary(&analysis), None);
        panel.load_policy(path);
        let summary = panel.policy_summary(&analysis).unwrap();
        assert!(summary.starts_with("Security policy: FAILED"), "{summary}");

        let invalid = directory.path().join("invalid.toml");
        std::fs::write(&invalid, "[password_policy]\nunknown = 1").unwrap();
        panel.load_policy(invalid);
        assert!(panel.policy_error.is_some());
        assert_eq!(panel.policy_summary(&analysis), Some(summary));
    }
}
