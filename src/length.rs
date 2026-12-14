use crate::length::LengthStatus::{Excellent, Good, Short, VeryShort};
#[derive(Debug)]

/// Classification of the input length.
pub enum LengthStatus {
    VeryShort,
    Short,
    Good,
    Excellent,
}

/// Length in Unicode scalar values and its classification.
pub struct LengthResult {
    pub count: usize,
    pub status: LengthStatus,
}

pub fn length(password: &str) -> LengthResult {
    let num = password.chars().count();
    let status = match num {
        0..=7 => VeryShort,
        8..=14 => Short,
        15..=19 => Good,
        20.. => Excellent,
    };
    LengthResult { count: num, status }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn length_boundaries() {
        for (n, expected) in [
            (0, "VeryShort"),
            (7, "VeryShort"),
            (8, "Short"),
            (14, "Short"),
            (15, "Good"),
            (19, "Good"),
            (20, "Excellent"),
            (64, "Excellent"),
        ] {
            let result = length(&"a".repeat(n));
            assert_eq!(result.count, n);
            assert_eq!(format!("{:?}", result.status), expected);
        }
    }
    #[test]
    fn unicode_and_spaces() {
        assert_eq!(length(" ñ😊 ").count, 4);
    }
}
