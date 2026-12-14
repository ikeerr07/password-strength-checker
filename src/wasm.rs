use crate::{evaluate, PasswordAnalysis};
use wasm_bindgen::prelude::*;

/// Structured local analysis available to JavaScript.
#[wasm_bindgen]
pub struct WebAnalysis {
    result: PasswordAnalysis,
}

/// Run the same local evaluator used by the desktop and terminal interfaces.
#[wasm_bindgen(js_name = evaluatePassword)]
pub fn evaluate_password(password: &str) -> WebAnalysis {
    WebAnalysis {
        result: evaluate(password),
    }
}

#[wasm_bindgen]
impl WebAnalysis {
    #[wasm_bindgen(getter)]
    pub fn length(&self) -> usize {
        self.result.length.count
    }

    #[wasm_bindgen(getter, js_name = complexityScore)]
    pub fn complexity_score(&self) -> usize {
        self.result.complexity.score
    }

    #[wasm_bindgen(getter, js_name = coveredCharacters)]
    pub fn covered_characters(&self) -> usize {
        self.result.patterns.covered_chars
    }

    #[wasm_bindgen(getter, js_name = estimatedEntropyBits)]
    pub fn estimated_entropy_bits(&self) -> f64 {
        self.result.entropy.estimated_bits
    }

    #[wasm_bindgen(getter, js_name = patternPenaltyBits)]
    pub fn pattern_penalty_bits(&self) -> f64 {
        self.result.entropy.pattern_penalty_bits
    }

    #[wasm_bindgen(getter, js_name = adjustedEntropyBits)]
    pub fn adjusted_entropy_bits(&self) -> f64 {
        self.result.entropy.adjusted_bits
    }

    #[wasm_bindgen(getter)]
    pub fn score(&self) -> usize {
        self.result.security.score
    }

    #[wasm_bindgen(getter)]
    pub fn status(&self) -> String {
        format!("{:?}", self.result.security.status)
    }

    pub fn patterns(&self) -> Vec<String> {
        self.result
            .patterns
            .patterns_detected
            .iter()
            .map(|rule| rule.label.to_owned())
            .collect()
    }

    pub fn recommendations(&self) -> Vec<String> {
        self.result
            .security
            .recommendations
            .iter()
            .map(|recommendation| (*recommendation).to_owned())
            .collect()
    }
}
