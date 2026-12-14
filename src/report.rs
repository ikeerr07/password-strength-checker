use crate::breaches::BreachStatus;
use password_strength_checker::{PasswordAnalysis, PatternType};

pub fn report(analysis: &PasswordAnalysis) {
    let PasswordAnalysis {
        length,
        complexity,
        patterns,
        entropy,
        security,
        personal_info,
    } = analysis;
    println!("\n========== LENGTH ANALYSIS ==========\n");
    println!("Password length: {} characters", length.count);
    println!("Length status: {:?}", length.status);

    println!("\n========== COMPLEXITY ANALYSIS ==========\n");
    println!("Uppercase: {}", complexity.flags.uppercase);
    println!("Lowercase: {}", complexity.flags.lowercase);
    println!("Numbers: {}", complexity.flags.numbers);
    println!("Special characters: {}", complexity.flags.special_char);
    println!("\nComplexity score: {}/4", complexity.score);
    println!("Complexity status: {:?}", complexity.status);

    println!("\n========== PATTERNS ANALYSIS ==========\n");
    for rule in PatternType::RULES {
        let result = if patterns
            .patterns_detected
            .iter()
            .any(|detected| detected.kind == rule.kind)
        {
            "DETECTED"
        } else {
            "NOT DETECTED"
        };
        println!("{:<27} {}", rule.label, result);
    }
    println!(
        "\nPattern types detected: {} / {}",
        patterns.patterns_detected.len(),
        PatternType::RULES.len()
    );
    println!(
        "Characters covered by predictable patterns: {} / {}",
        patterns.covered_chars, length.count
    );

    println!("\n========== ENTROPY ANALYSIS ==========\n");
    println!("{entropy}");
    println!("Model estimate. Actual entropy depends on how the password was chosen.");

    println!("\n========== PERSONAL INFORMATION ==========\n");
    println!("{personal_info}");

    println!("\n========== SECURITY SCORE ==========\n");
    let filled = security.score.min(100) / 5;
    println!(
        "[{}{}] {}/100",
        "#".repeat(filled),
        "-".repeat(20 - filled),
        security.score
    );
    println!("Estimated strength: {:?}", security.status);
    println!("\nRecommendations:");
    for recommendation in &security.recommendations {
        println!("- {}", recommendation);
    }
    println!("\nRelative estimate based on length, character variety, and detected patterns.");
}

pub fn report_breaches(status: BreachStatus) {
    println!("\n========== BREACH CHECK ==========\n");
    let message = match status {
        BreachStatus::Skipped => "Not checked. Use --check-breaches to query Pwned Passwords.",
        BreachStatus::Found => {
            "WARNING: Password found in known breaches. Change it wherever you use it."
        }
        BreachStatus::NoMatch => "No match in the Pwned Passwords dataset.",
        BreachStatus::Unavailable => "Breach check unavailable.",
    };
    println!("{message}\n");
}
