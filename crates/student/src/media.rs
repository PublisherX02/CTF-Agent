//! Metadata explorer for MP3 and MP4 files: tags, comments, boxes a player ignores and bytes
//! after the end, which is where a challenge likes to hide text.

use crate::decode;

const MAX_LINES: usize = 200;
const MAX_DEPTH: usize = 8;

fn be32(b: &[u8]) -> usize {
    b.iter().take(4).fold(0, |n, x| (n << 8) | *x as usize)
}

/// Seven bits per byte, as ID3 sizes are written.
fn synchsafe(b: &[u8]) -> usize {
    b.iter()
        .take(4)
        .fold(0, |n, x| (n << 7) | (*x & 0x7f) as usize)
}

/// Text in a tag: UTF-16 if marked, otherwise bytes read as UTF-8.
fn text(b: &[u8]) -> String {
    let wide = |b: &[u8], big: bool| {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                if big {
                    u16::from_be_bytes([c[0], c[1]])
                } else {
                    u16::from_le_bytes([c[0], c[1]])
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    let s = match b {
        [0xff, 0xfe, rest @ ..] => wide(rest, false),
        [0xfe, 0xff, rest @ ..] => wide(rest, true),
        _ => String::from_utf8_lossy(b).into_owned(),
    };
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect::<String>()
        .trim()
        .to_string()
}

struct Out {
    lines: Vec<String>,
}

impl Out {
    fn add(&mut self, line: String) {
        if self.lines.len() < MAX_LINES {
            self.lines.push(line);
        }
    }

    /// A value, with its decoding when it looks like base64.
    fn value(&mut self, label: &str, value: &str) {
        self.add(format!("{label}: {value}"));
        let word = value.trim();
        if word.len() >= 12
            && !word.contains(' ')
            && let Some(bytes) = decode::base64_decode(word)
            && decode::printable_ratio(&bytes) > 0.95
        {
            self.add(format!(
                "    (base64, decodes to: {})",
                String::from_utf8_lossy(&bytes)
            ));
        }
    }
}

fn id3(data: &[u8], out: &mut Out) -> usize {
    if data.len() < 10 || &data[..3] != b"ID3" {
        return 0;
    }
    let version = data[3];
    let end = (10 + synchsafe(&data[6..10])).min(data.len());
    out.add(format!("ID3v2.{version} tag, {end} bytes"));
    let mut at = 10;
    while at + 10 <= end && data[at] != 0 {
        let id = String::from_utf8_lossy(&data[at..at + 4]).into_owned();
        let size = if version >= 4 {
            synchsafe(&data[at + 4..])
        } else {
            be32(&data[at + 4..])
        };
        let body = &data[at + 10..(at + 10).saturating_add(size).min(end)];
        match (id.as_str(), body) {
            ("APIC", _) => out.add(format!("APIC: an attached picture, {} bytes", body.len())),
            ("COMM", [_, _, _, _, rest @ ..]) => out.value("COMM (comment)", &text(rest)),
            (id, [_, rest @ ..]) if id.starts_with('T') => out.value(id, &text(rest)),
            (id, body) => out.value(id, &text(body)),
        }
        at = at.saturating_add(10 + size);
    }
    // Room left inside the tag that no frame uses.
    let spare = text(&data[at.min(end)..end]);
    if !spare.is_empty() {
        out.value("Unused space inside the tag", &spare);
    }
    end
}

fn boxes(data: &[u8], depth: usize, out: &mut Out) {
    let mut at = 0;
    while at + 8 <= data.len() {
        let mut size = be32(&data[at..]);
        let kind = &data[at + 4..at + 8];
        if size == 0 {
            size = data.len() - at;
        }
        if size < 8 || size > data.len() - at {
            break;
        }
        let name: String = kind.iter().map(|b| *b as char).collect();
        let body = &data[at + 8..at + size];
        let pad = "  ".repeat(depth);
        out.add(format!("{pad}box '{name}', {} bytes", body.len()));
        let inner = depth < MAX_DEPTH;
        match kind {
            b"moov" | b"udta" | b"trak" | b"mdia" | b"minf" | b"ilst" if inner => {
                boxes(body, depth + 1, out)
            }
            b"meta" if inner && body.len() > 4 => boxes(&body[4..], depth + 1, out),
            b"data" if body.len() > 8 => out.value(&format!("{pad}value"), &text(&body[8..])),
            b"mdat" => {}
            b"free" | b"skip" | b"uuid" => {
                let t = text(body);
                if !t.is_empty() {
                    out.value(&format!("{pad}hidden in a box players ignore"), &t);
                }
            }
            _ if kind[0] == 0xa9 && inner => boxes(body, depth + 1, out),
            _ => {}
        }
        at += size;
    }
    if depth == 0 && at < data.len() {
        out.value("After the last box", &text(&data[at..]));
    }
}

/// Everything readable about an MP3 or MP4 file that playing it would not show.
pub fn explore(data: &[u8]) -> String {
    let mut out = Out { lines: Vec::new() };
    if data.len() > 12 && &data[4..8] == b"ftyp" {
        out.add("MP4 / QuickTime file".to_string());
        boxes(data, 0, &mut out);
    } else {
        let tag_end = id3(data, &mut out);
        if data.len() >= tag_end + 128 && &data[data.len() - 128..data.len() - 125] == b"TAG" {
            let t = &data[data.len() - 125..];
            for (label, range) in [
                ("title", 0..30),
                ("artist", 30..60),
                ("album", 60..90),
                ("comment", 94..124),
            ] {
                let v = text(&t[range]);
                if !v.is_empty() {
                    out.value(&format!("ID3v1 {label}"), &v);
                }
            }
        }
        // Readable runs in the sound data: a message stuck between or after the frames.
        for run in data[tag_end..]
            .split(|b| !(0x20..0x7f).contains(b))
            .filter(|r| r.len() >= 8 && !r.starts_with(b"TAG"))
            .take(20)
        {
            out.value("Text in the sound data", &text(run));
        }
    }
    if out.lines.is_empty() {
        out.add("No tags, comments or extra text found.".to_string());
    }
    out.lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth;

    #[test]
    fn finds_text_in_mp3_tags_and_mp4_boxes() {
        let mp3 = synth::mp3(
            &[("TIT2", "a song"), ("COMM", "learn{in_the_comment}")],
            b"",
        );
        let r = explore(&mp3);
        assert!(r.contains("COMM (comment): learn{in_the_comment}"), "{r}");
        assert!(r.contains("TIT2: a song"), "{r}");
        let mp4 = synth::mp4("a clip", "bGVhcm57aW5fYV9ib3h9");
        let r = explore(&mp4);
        assert!(r.contains("decodes to: learn{in_a_box}"), "{r}");
    }

    #[test]
    fn broken_and_hostile_files_do_not_panic() {
        for junk in [
            &b"ID3\x03\0\0\x7f\x7f\x7f\x7fTIT2\xff\xff\xff\xff"[..],
            b"\0\0\0\x08ftyp\xff\xff\xff\xffmoov",
            b"",
            b"ID3",
        ] {
            let _ = explore(junk);
        }
    }
}
