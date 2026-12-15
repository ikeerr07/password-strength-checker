use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use eframe::egui;
use password_strength_checker::{BreachQuery, BreachStatus};

#[derive(Default)]
pub(super) struct BreachCheck {
    status: BreachStatus,
    pending: Option<Receiver<BreachStatus>>,
}

impl BreachCheck {
    pub(super) fn show(&mut self, ui: &mut egui::Ui) {
        self.poll();
        ui.label(self.message());
    }

    #[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
    pub(super) fn status(&self) -> BreachStatus {
        self.status
    }

    pub(super) fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn start(&mut self, query: BreachQuery, context: &egui::Context) {
        self.status = BreachStatus::Skipped;
        let (sender, receiver) = mpsc::channel();
        let context = context.clone();
        let worker = thread::Builder::new()
            .name("breach-lookup".into())
            .spawn(move || {
                let _ = sender.send(query.lookup());
                context.request_repaint();
            });
        if worker.is_ok() {
            self.pending = Some(receiver);
        } else {
            self.status = BreachStatus::Unavailable;
        }
    }

    fn poll(&mut self) {
        if let Some(receiver) = &self.pending {
            self.status = match receiver.try_recv() {
                Ok(status) => status,
                Err(TryRecvError::Disconnected) => BreachStatus::Unavailable,
                Err(TryRecvError::Empty) => return,
            };
            self.pending = None;
        }
    }

    fn message(&self) -> &'static str {
        if self.is_pending() {
            return "Checking Pwned Passwords…";
        }
        match self.status {
            BreachStatus::Skipped => "Not checked.",
            BreachStatus::Found => {
                "Found in known breaches. Change this password wherever you use it."
            }
            BreachStatus::NoMatch => "No match in the Pwned Passwords dataset.",
            BreachStatus::Unavailable => "Breach lookup unavailable.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_status_when_a_lookup_finishes() {
        for status in [
            BreachStatus::Found,
            BreachStatus::NoMatch,
            BreachStatus::Unavailable,
        ] {
            let (sender, receiver) = mpsc::channel();
            let mut check = BreachCheck {
                pending: Some(receiver),
                ..Default::default()
            };
            check.poll();
            assert!(check.is_pending());
            sender.send(status).unwrap();
            check.poll();
            assert_eq!(check.status(), status);
            assert!(!check.is_pending());
        }
    }

    #[test]
    fn resetting_after_an_edit_discards_the_in_flight_result() {
        let (sender, receiver) = mpsc::channel();
        let mut check = BreachCheck {
            pending: Some(receiver),
            ..Default::default()
        };
        assert!(check.is_pending());
        check = BreachCheck::default();
        assert!(sender.send(BreachStatus::Found).is_err());
        check.poll();
        assert_eq!(check.status(), BreachStatus::Skipped);
    }
}
