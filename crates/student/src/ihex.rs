//! Intel HEX (firmware text) to a flat binary, so the usual file tools can look at it.

use std::collections::BTreeMap;

/// A flat image: the lowest address and the bytes from there (gaps are 0xff, like erased flash).
#[derive(Debug, PartialEq, Eq)]
pub struct Image {
    pub base: u32,
    pub bytes: Vec<u8>,
}

const MAX_SPAN: u32 = 64 << 20;

pub fn looks_like_ihex(head: &[u8]) -> bool {
    let t = String::from_utf8_lossy(head);
    let mut lines = t.lines().filter(|l| !l.trim().is_empty());
    let ok = |l: &str| {
        let l = l.trim();
        l.len() >= 11 && l.starts_with(':') && l[1..].bytes().all(|c| c.is_ascii_hexdigit())
    };
    matches!((lines.next(), lines.next()), (Some(a), Some(b)) if ok(a) && ok(b))
}

pub fn parse(text: &str) -> Result<Image, String> {
    let mut mem: BTreeMap<u32, u8> = BTreeMap::new();
    let mut upper: u32 = 0;
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let n = n + 1;
        let hex = line
            .strip_prefix(':')
            .ok_or(format!("line {n} does not start with ':'"))?;
        if !hex.len().is_multiple_of(2) || hex.len() < 10 {
            return Err(format!("line {n} has the wrong length"));
        }
        let raw: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<_, _>>()
            .map_err(|_| format!("line {n} has a character that is not hex"))?;
        if raw.iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
            return Err(format!("line {n} has a bad checksum"));
        }
        let len = raw[0] as usize;
        if raw.len() != len + 5 {
            return Err(format!("line {n}: the length byte does not match"));
        }
        let addr = u16::from_be_bytes([raw[1], raw[2]]) as u32;
        let data = &raw[4..4 + len];
        match raw[3] {
            0x00 => {
                for (i, b) in data.iter().enumerate() {
                    mem.insert(upper.wrapping_add(addr + i as u32), *b);
                }
                if mem.len() as u64 > MAX_SPAN as u64 {
                    return Err("the image is larger than 64 MiB".into());
                }
            }
            0x01 => break,
            0x02 if len == 2 => upper = (u16::from_be_bytes([data[0], data[1]]) as u32) << 4,
            0x04 if len == 2 => upper = (u16::from_be_bytes([data[0], data[1]]) as u32) << 16,
            _ => {}
        }
    }
    let (Some((&lo, _)), Some((&hi, _))) = (mem.iter().next(), mem.iter().next_back()) else {
        return Err("no data records".into());
    };
    if hi - lo >= MAX_SPAN {
        return Err("the addresses are spread over more than 64 MiB".into());
    }
    let mut bytes = vec![0xffu8; (hi - lo + 1) as usize];
    for (a, b) in mem {
        bytes[(a - lo) as usize] = b;
    }
    Ok(Image { base: lo, bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(addr: u16, ty: u8, data: &[u8]) -> String {
        let mut raw = vec![data.len() as u8, (addr >> 8) as u8, addr as u8, ty];
        raw.extend_from_slice(data);
        let sum = raw.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        raw.push(0u8.wrapping_sub(sum));
        format!(
            ":{}",
            raw.iter().map(|b| format!("{b:02X}")).collect::<String>()
        )
    }

    #[test]
    fn records_become_a_flat_image() {
        let t = format!(
            "{}\n{}\n{}\n",
            record(0, 0, b"flag{"),
            record(8, 0, b"hex}"),
            record(0, 1, &[])
        );
        assert!(looks_like_ihex(t.as_bytes()));
        let img = parse(&t).unwrap();
        assert_eq!(img.base, 0);
        assert_eq!(&img.bytes[..5], b"flag{");
        assert_eq!(&img.bytes[5..8], &[0xff; 3]);
        assert_eq!(&img.bytes[8..], b"hex}");
    }

    #[test]
    fn extended_addresses_bad_sums_and_junk_are_handled() {
        let t = format!(
            "{}\n{}\n{}\n",
            record(0, 4, &[0x00, 0x01]),
            record(0x10, 0, b"abc"),
            record(0, 1, &[])
        );
        let img = parse(&t).unwrap();
        assert_eq!(img.base, 0x10010);
        let bad = t.replace("616263", "616264");
        assert!(parse(&bad).unwrap_err().contains("checksum"));
        assert!(parse("hello").is_err());
        assert!(parse(":10").is_err());
        assert!(parse(&record(0, 1, &[])).is_err());
        assert!(!looks_like_ihex(b"just some text\nnothing else\n"));
        let far = format!(
            "{}\n{}\n{}\n",
            record(0, 0, b"a"),
            record(0, 4, &[0xff, 0xff]),
            record(0, 0, b"b")
        );
        assert!(parse(&far).is_err());
    }
}
