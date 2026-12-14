//! Validation set and comparison with zxcvbn, shared by `tests/validation.rs`
//! and `examples/validation_report.rs`.

// The test reads only some fields; the report reads all of them.
#![allow(dead_code)]

use password_strength_checker::{evaluate, SecurityStatus};

/// One password of `passwords.tsv`.
pub struct Entry {
    pub category: &'static str,
    pub password: &'static str,
    pub note: &'static str,
}

/// Our result and zxcvbn's for one entry.
pub struct Row {
    pub entry: Entry,
    pub score: usize,
    pub status: SecurityStatus,
    pub bits: f64,
    pub zxcvbn_score: u8,
    pub zxcvbn_bits: f64,
}

pub fn entries() -> Vec<Entry> {
    include_str!("passwords.tsv")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('\t');
            let category = fields.next().expect("category");
            let password = fields.next().expect("password");
            let note = fields.next().unwrap_or("");
            Entry {
                category,
                password,
                note,
            }
        })
        .collect()
}

pub fn rows() -> Vec<Row> {
    entries()
        .into_iter()
        .map(|entry| {
            let analysis = evaluate(entry.password);
            let reference = zxcvbn::zxcvbn(entry.password, &[]);
            Row {
                score: analysis.security.score,
                status: analysis.security.status,
                bits: analysis.entropy.adjusted_bits,
                zxcvbn_score: u8::from(reference.score()),
                zxcvbn_bits: reference.guesses_log10() * 10f64.log2(),
                entry,
            }
        })
        .collect()
}

/// Whether a result meets its category's expectation; `None` for known gaps.
pub fn meets_expectation(category: &str, status: &SecurityStatus) -> Option<bool> {
    use SecurityStatus::*;
    Some(match category {
        "leaked" => matches!(status, VeryWeak),
        "predictable" => matches!(status, VeryWeak | Weak),
        "passphrase" => matches!(status, Fair | Strong),
        "random_short" => matches!(status, VeryWeak | Fair),
        "random" => matches!(status, VeryStrong),
        "known_gap" => return None,
        other => panic!("unknown category {other}"),
    })
}

/// Spearman rank correlation, with tied values sharing their average rank.
pub fn spearman(a: &[f64], b: &[f64]) -> f64 {
    let (a, b) = (ranks(a), ranks(b));
    let mean = (a.len() as f64 + 1.0) / 2.0;
    let (mut covariance, mut var_a, mut var_b) = (0.0, 0.0, 0.0);
    for (x, y) in a.iter().zip(&b) {
        covariance += (x - mean) * (y - mean);
        var_a += (x - mean).powi(2);
        var_b += (y - mean).powi(2);
    }
    covariance / (var_a * var_b).sqrt()
}

fn ranks(values: &[f64]) -> Vec<f64> {
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by(|&i, &j| values[i].total_cmp(&values[j]));
    let mut ranks = vec![0.0; values.len()];
    let mut start = 0;
    while start < order.len() {
        let mut end = start + 1;
        while end < order.len() && values[order[end]] == values[order[start]] {
            end += 1;
        }
        let average = (start + end + 1) as f64 / 2.0;
        for &index in &order[start..end] {
            ranks[index] = average;
        }
        start = end;
    }
    ranks
}
