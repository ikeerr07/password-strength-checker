use crate::password_check::PasswordAnalysis;
use crate::patterns::PatternType;

pub fn report(analysis: &PasswordAnalysis) {
    let PasswordAnalysis {
        length,
        complexity,
        patterns,
        security,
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
    println!("\nHeuristic estimate only; no breach check or entropy measurement.");
    println!("====================================\n");
}
