//! What kind of challenge this looks like, from the files handed to the player. It only decides
//! which slow steps go first: nothing is shut out for good.

use crate::triage::{self, Kind};
use regex::Regex;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Category {
    Crypto,
    Rev,
    Forensics,
    #[default]
    Unknown,
}

impl Category {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "crypto" => Some(Self::Crypto),
            "rev" | "reverse" => Some(Self::Rev),
            "forensics" | "stego" => Some(Self::Forensics),
            _ => None,
        }
    }

    /// Slow steps of another category wait until the first pass has found nothing.
    pub fn holds_back(self, tool: &str) -> bool {
        match tool {
            "script_math" | "script_crypto" | "script_rsa" => {
                matches!(self, Self::Rev | Self::Forensics)
            }
            "script_angr" | "script_checkfn" | "ghidra_decompile" => {
                matches!(self, Self::Crypto | Self::Forensics)
            }
            _ => false,
        }
    }
}

/// Signs of cryptography in a text: big numbers, long encoded data or the words of the trade.
pub fn crypto_evidence(text: &str) -> bool {
    Regex::new(
        r"(?i)\d{30,}|[0-9a-f]{32,}|[A-Za-z0-9+/]{40,}|\b(?:aes|rsa|xor|cipher\w*|crypt\w*|encrypt\w*|decrypt\w*|getprime|modulus)\b|pow\(|random\.|\^=?\s*(?:key|0x)|\[(?:\s*\d+\s*,){31,}",
    )
    .is_ok_and(|re| re.is_match(text))
}

pub fn detect(files: &[PathBuf]) -> Category {
    let (mut program, mut evidence, mut source, mut crypto) = (false, false, false, false);
    let mut words = Category::Unknown;
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let mut head = Vec::new();
        if std::fs::File::open(path)
            .and_then(|f| {
                std::io::Read::read_to_end(&mut std::io::Read::take(f, 256 << 10), &mut head)
            })
            .is_err()
        {
            continue;
        }
        if name == "description.txt" {
            let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            words = if ["encrypt", "cipher", "decrypt", "rsa"]
                .iter()
                .any(|w| text.contains(w))
            {
                Category::Crypto
            } else if ["revers", "crackme", "keygen"]
                .iter()
                .any(|w| text.contains(w))
            {
                Category::Rev
            } else if ["forensic", "capture", "memory dump", "disk"]
                .iter()
                .any(|w| text.contains(w))
            {
                Category::Forensics
            } else {
                Category::Unknown
            };
            continue;
        }
        let Ok(t) = triage::triage(&head, &name, triage::DEFAULT_FLAG_PATTERN) else {
            continue;
        };
        match t.kind {
            Kind::Elf | Kind::Pe => program = true,
            Kind::Pcap
            | Kind::Pcapng
            | Kind::Fs
            | Kind::Png
            | Kind::Jpeg
            | Kind::Bmp
            | Kind::Gif
            | Kind::Wav => evidence = true,
            Kind::Text => {
                let text = String::from_utf8_lossy(&head);
                crypto |= crypto_evidence(&text);
                source |= [".java", ".c", ".cpp", ".js", ".asm", ".s"]
                    .iter()
                    .any(|e| name.ends_with(e));
            }
            _ => {}
        }
    }
    // Files say more than wording; the wording settles what the files leave open.
    if program {
        Category::Rev
    } else if evidence {
        Category::Forensics
    } else if words != Category::Unknown {
        words
    } else if source {
        Category::Rev
    } else if crypto {
        Category::Crypto
    } else {
        Category::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(files: &[(&str, &[u8])]) -> Category {
        let d = tempfile::tempdir().unwrap();
        let paths: Vec<PathBuf> = files
            .iter()
            .map(|(n, b)| {
                let p = d.path().join(n);
                std::fs::write(&p, b).unwrap();
                p
            })
            .collect();
        detect(&paths)
    }

    #[test]
    fn files_and_wording_give_the_category() {
        assert_eq!(case(&[("a.bin", b"\x7fELF\x02\x01\x01")]), Category::Rev);
        assert_eq!(
            case(&[("a.pcap", b"\xd4\xc3\xb2\xa1\x02\x00")]),
            Category::Forensics
        );
        assert_eq!(
            case(&[("o.txt", b"n = 1234567890123456789012345678901234567890")]),
            Category::Crypto
        );
        assert_eq!(
            case(&[("V.java", b"class V { boolean check() { return true; } }")]),
            Category::Rev
        );
        assert_eq!(case(&[("n.txt", b"hello there")]), Category::Unknown);
    }

    #[test]
    fn only_the_slow_steps_of_other_categories_wait() {
        assert!(Category::Rev.holds_back("script_math"));
        assert!(!Category::Crypto.holds_back("script_math"));
        assert!(Category::Forensics.holds_back("script_angr"));
        assert!(!Category::Rev.holds_back("script_angr"));
        assert!(!Category::Rev.holds_back("script_gates"));
        assert!(!Category::Unknown.holds_back("script_math"));
    }
}
