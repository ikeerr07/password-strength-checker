use crate::complexity::ComplexityResult;
use crate::length::LengthResult;
use crate::patterns::{PatternResult, PatternType};
use crate::scoring::SecurityResult;

pub fn report(
    length: &LengthResult,
    complexity: &ComplexityResult,
    patterns: &PatternResult,
    security: &SecurityResult,
) {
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
    let categories = [
        (PatternType::Numeric, "Numeric sequences"),
        (PatternType::Alphabetic, "Alphabetic sequences"),
        (PatternType::RepeatedChar, "Repeated characters"),
        (PatternType::KeyboardPatterns, "Keyboard patterns"),
        (PatternType::Common, "Common words"),
        (PatternType::Dates, "Possible dates or years"),
        (PatternType::RepeatedPatt, "Repeated patterns"),
        (PatternType::Leetspeak, "Leetspeak"),
    ];
    for (kind, label) in categories {
        let result = if patterns.patterns_detected.contains(&kind) {
            "DETECTED"
        } else {
            "NOT DETECTED"
        };
        println!("{:<27} {}", label, result);
    }
    println!("\nPattern types detected: {} / 8", patterns.count);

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
