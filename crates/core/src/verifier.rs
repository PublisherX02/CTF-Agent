//! Flag verification. Success is decided by code, never by the model's opinion.

use regex::Regex;

pub struct FlagVerifier {
    pattern: Regex,
    expected: Option<String>,
}

impl FlagVerifier {
    /// `pattern` is the competition's flag format, e.g. `CTF\{[^}]+\}`.
    /// `expected` is set in benchmarks, where the true flag is known.
    pub fn new(pattern: &str, expected: Option<&str>) -> Result<Self, regex::Error> {
        Ok(Self {
            pattern: Regex::new(pattern)?,
            expected: expected.map(str::to_owned),
        })
    }

    /// Every substring of `text` that looks like a flag.
    pub fn find_candidates(&self, text: &str) -> Vec<String> {
        self.pattern
            .find_iter(text)
            .map(|m| m.as_str().to_owned())
            .collect()
    }

    /// True if `candidate` is accepted: equals the expected flag when known,
    /// otherwise matches the format exactly.
    pub fn check(&self, candidate: &str) -> bool {
        let candidate = candidate.trim();
        match &self.expected {
            Some(flag) => candidate == flag,
            None => self
                .pattern
                .find(candidate)
                .is_some_and(|m| m.start() == 0 && m.end() == candidate.len()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_candidates_in_noise() {
        let v = FlagVerifier::new(r"CTF\{[^}]+\}", None).unwrap();
        let found = v.find_candidates("junk CTF{a_b} more CTF{c}");
        assert_eq!(found, vec!["CTF{a_b}", "CTF{c}"]);
    }

    #[test]
    fn expected_flag_must_match_exactly() {
        let v = FlagVerifier::new(r"CTF\{[^}]+\}", Some("CTF{right}")).unwrap();
        assert!(v.check(" CTF{right}\n"));
        assert!(!v.check("CTF{wrong}"));
    }

    #[test]
    fn without_expected_format_must_match_whole_string() {
        let v = FlagVerifier::new(r"CTF\{[^}]+\}", None).unwrap();
        assert!(v.check("CTF{ok}"));
        assert!(!v.check("the flag is CTF{ok}"));
    }
}
