//! Checks the estimator against the validation set and against zxcvbn.
//! `cargo run -p password-strength-checker --example validation_report`
//! prints the full comparison.
#![cfg(feature = "dictionaries")]

use password_strength_checker::SecurityStatus;

mod validation {
    pub mod set;
}
use validation::set;

/// Minimum rank agreement with zxcvbn. It measured 0.91 when the set was
/// built; a drop below this means the two estimators order passwords
/// differently and the change needs a look.
const MIN_SPEARMAN: f64 = 0.85;

#[test]
fn every_category_meets_its_expectation() {
    let failures: Vec<_> = set::rows()
        .into_iter()
        .filter(|row| set::meets_expectation(row.entry.category, &row.status) == Some(false))
        .map(|row| {
            format!(
                "{} {:?}: {}",
                row.entry.category, row.entry.password, row.status
            )
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn orders_passwords_like_zxcvbn() {
    let rows: Vec<_> = set::rows()
        .into_iter()
        .filter(|row| row.entry.category != "known_gap")
        .collect();
    let ours: Vec<f64> = rows.iter().map(|row| row.bits).collect();
    let theirs: Vec<f64> = rows.iter().map(|row| row.zxcvbn_bits).collect();
    let correlation = set::spearman(&ours, &theirs);
    assert!(correlation >= MIN_SPEARMAN, "Spearman {correlation:.3}");
}

#[test]
fn agrees_with_zxcvbn_at_both_ends() {
    for row in set::rows() {
        let password = row.entry.password;
        // What zxcvbn cracks within a million guesses is never above Weak here.
        if row.zxcvbn_score <= 1 {
            assert!(
                matches!(row.status, SecurityStatus::VeryWeak | SecurityStatus::Weak),
                "{password:?}: {} here, zxcvbn {}",
                row.status,
                row.zxcvbn_score
            );
        }
        // What is Very Strong here is also zxcvbn's strongest class.
        if row.status == SecurityStatus::VeryStrong {
            assert_eq!(row.zxcvbn_score, 4, "{password:?}");
        }
    }
}

#[test]
fn spearman_handles_ties_and_order() {
    assert_eq!(set::spearman(&[1.0, 2.0, 3.0], &[10.0, 20.0, 30.0]), 1.0);
    assert_eq!(set::spearman(&[1.0, 2.0, 3.0], &[30.0, 20.0, 10.0]), -1.0);
    let tied = set::spearman(&[1.0, 1.0, 2.0], &[5.0, 5.0, 9.0]);
    assert!((tied - 1.0).abs() < 1e-12);
}
