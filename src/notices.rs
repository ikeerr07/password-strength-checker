//! Licence and attribution texts that ship with every binary.
//!
//! The constants are embedded only in the programs that use them.

/// Apache License 2.0, the licence of this crate.
pub const LICENSE: &str = include_str!("../LICENSE");

/// Copyright notice and data attributions (Pwned Passwords, zxcvbn, INE).
pub const NOTICE: &str = include_str!("../NOTICE");

/// What the application handles, what it sends and to whom, in English and Spanish.
pub const PRIVACY: &str = include_str!("../PRIVACY.md");

/// Licences of the third-party Rust libraries included in the binaries,
/// generated with cargo-about.
pub const THIRD_PARTY_NOTICES: &str = include_str!("../THIRD-PARTY-NOTICES");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_credit_the_data_sources_and_dependencies() {
        assert!(LICENSE.contains("Apache License"));
        for credit in [
            "Pwned Passwords",
            "zxcvbn",
            "www.ine.es",
            "THIRD-PARTY-NOTICES",
        ] {
            assert!(NOTICE.contains(credit), "{credit}");
        }
        for licence in [
            "SIL Open Font License",
            "Ubuntu Font Licence",
            "Community Data License",
        ] {
            assert!(THIRD_PARTY_NOTICES.contains(licence), "{licence}");
        }
    }
}
