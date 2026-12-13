use crate::complexity::complexity;
use crate::length::length;
use crate::patterns::patterns;
use crate::report::report;
use crate::scoring::scoring;

pub fn password_check(password: String) {
    let length = length(&password);
    let complexity = complexity(&password);
    let patterns = patterns(&password);
    let security = scoring(&length, &complexity, &patterns);
    report(&length, &complexity, &patterns, &security);
}
