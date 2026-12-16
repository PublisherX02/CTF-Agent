//! Facts one step learns and another can use: stated passwords and keys, named numbers, long hex
//! values and the flag format. Only what a text says is recorded; nothing is guessed.

use regex::Regex;

/// The file the gate scripts read; they run with the output folder as working directory.
pub const FILE: &str = "ctfa-facts.txt";

const MAX_FACTS: usize = 200;
const MAX_VALUE: usize = 4000;

#[derive(Default)]
pub struct Facts {
    lines: Vec<String>,
}

impl Facts {
    /// Grows with every new fact, so a step can tell whether it has seen them all.
    pub fn version(&self) -> usize {
        self.lines.len()
    }

    pub fn text(&self) -> String {
        self.lines.iter().map(|l| format!("{l}\n")).collect()
    }

    fn add(&mut self, line: String) {
        if self.lines.len() < MAX_FACTS && line.len() <= MAX_VALUE && !self.lines.contains(&line) {
            self.lines.push(line);
        }
    }

    pub fn absorb(&mut self, text: &str) {
        for p in crate::autosolve::find_passwords(text) {
            self.add(format!("password: {p}"));
        }
        let each = |pattern: &str, f: &mut dyn FnMut(&regex::Captures)| {
            if let Ok(re) = Regex::new(pattern) {
                re.captures_iter(text).take(50).for_each(|c| f(&c));
            }
        };
        // The word only: a whole example such as Word{XXXX} would look like a found flag.
        each(
            r"(?i:flag format|wrap(?: it| the flag| your answer)? (?:with|in))\s*:?\s*([A-Za-z0-9_]{2,20})\{",
            &mut |c| self.add(format!("Flag format: {}{{", &c[1])),
        );
        each(
            r#"(?i)\bkey\s*(?:is|=|:)\s*(?:'([^'\n]{3,64})'|"([^"\n]{3,64})")"#,
            &mut |c| {
                if let Some(v) = c.get(1).or_else(|| c.get(2)) {
                    self.add(format!("key = '{}'", v.as_str()));
                }
            },
        );
        // Single-letter names are what RSA and discrete-log puzzles use; other names need a big value.
        each(
            r"(?m)\b([A-Za-z_][A-Za-z0-9_]{0,15})\s*[:=]\s*(0x[0-9a-fA-F]{2,}|\d{2,})\b",
            &mut |c| {
                let name = c[1].to_ascii_lowercase();
                let known = [
                    "n", "e", "c", "p", "q", "d", "g", "y", "h", "r", "s", "ct", "enc",
                ]
                .contains(&name.trim_end_matches(|ch: char| ch.is_ascii_digit()));
                if c[2].len() >= 20 || (known && c[2].len() >= 2) {
                    self.add(format!("{} = {}", &c[1], &c[2]));
                }
            },
        );
        each(r"\b((?:[0-9a-f]{2}){16,})\b", &mut |c| {
            if !c[1].bytes().all(|b| b.is_ascii_digit()) {
                self.add(format!("blob = {}", &c[1]));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stated_facts_are_recorded_once() {
        let mut f = Facts::default();
        let text = "Flag format: Demo{XXXX}\nthe password is 'hunter22'\nKey: \"lemon\"\nn = 123456789012345678901234567890\ne=65537\ncount = 12\nct 00112233445566778899aabbccddeeff0011\n";
        f.absorb(text);
        f.absorb(text);
        let out = f.text();
        for want in [
            "Flag format: Demo{\n",
            "password: hunter22\n",
            "key = 'lemon'\n",
            "n = 123456789012345678901234567890\n",
            "e = 65537\n",
            "blob = 00112233445566778899aabbccddeeff0011\n",
        ] {
            assert_eq!(out.matches(want).count(), 1, "{want} in {out}");
        }
        assert!(!out.contains("count"), "{out}");
        assert!(!out.contains("XXXX"), "{out}");
    }

    #[test]
    fn ordinary_text_gives_no_facts() {
        let mut f = Facts::default();
        f.absorb("The key to success is practice. Version: 3 of 10.");
        assert_eq!(f.version(), 0, "{}", f.text());
    }
}
