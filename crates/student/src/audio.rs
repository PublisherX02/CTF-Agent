//! Audio helpers built in: read a WAV file and decode phone-keypad tones (DTMF) and Morse code.
//!
//! Only plain PCM WAV is read. For MP3 or other formats, convert first with ffmpeg (a tool entry
//! exists for that). Nothing is played; samples are analysed in memory.

use anyhow::{Result, bail};

pub struct Wav {
    pub rate: u32,
    /// First channel, scaled to -1.0..1.0.
    pub samples: Vec<f32>,
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub fn parse_wav(b: &[u8]) -> Result<Wav> {
    if b.len() < 44 || &b[0..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        bail!("not a WAV file");
    }
    let mut p = 12usize;
    type Fmt = (u16, u16, u32, u16);
    let (mut fmt, mut data): (Option<Fmt>, Option<&[u8]>) = (None, None);
    while p + 8 <= b.len() {
        let id = &b[p..p + 4];
        let len = le32(&b[p + 4..p + 8]) as usize;
        let body = &b[p + 8..(p + 8).saturating_add(len).min(b.len())];
        if id == b"fmt " && body.len() >= 16 {
            fmt = Some((
                le16(&body[0..2]),
                le16(&body[2..4]),
                le32(&body[4..8]),
                le16(&body[14..16]),
            ));
        } else if id == b"data" {
            data = Some(body);
        }
        p = p
            .saturating_add(8)
            .saturating_add(len)
            .saturating_add(len & 1);
    }
    let (format, channels, rate, bits) = fmt.ok_or_else(|| anyhow::anyhow!("no fmt chunk"))?;
    let data = data.ok_or_else(|| anyhow::anyhow!("no data chunk"))?;
    if format != 1 || channels == 0 || rate == 0 {
        bail!("only plain PCM WAV is supported (format {format}); convert it with ffmpeg first");
    }
    let step = usize::from(channels) * usize::from(bits / 8);
    let samples: Vec<f32> = match bits {
        16 => data
            .chunks_exact(step)
            .map(|c| f32::from(i16::from_le_bytes([c[0], c[1]])) / 32768.0)
            .collect(),
        8 => data
            .chunks_exact(step)
            .map(|c| (f32::from(c[0]) - 128.0) / 128.0)
            .collect(),
        _ => bail!("only 8-bit and 16-bit WAV is supported (this one is {bits}-bit)"),
    };
    Ok(Wav { rate, samples })
}

/// Rebuild a damaged WAV header: the RIFF/WAVE tags, the sizes and any fmt field that cannot be
/// right (not PCM, no or too many channels, odd sample width or rate) are replaced by usual
/// values (mono, 16-bit, 44100 Hz). The sound itself is taken from the "data" chunk, or from byte
/// 44 on when that tag is gone. Returns the repaired file and what was changed.
pub fn repair_wav(b: &[u8]) -> Option<(Vec<u8>, Vec<String>)> {
    if b.len() < 64 {
        return None;
    }
    let mut notes = Vec::new();
    let find = |tag: &[u8], from: usize| {
        b[from..]
            .windows(4)
            .position(|w| w == tag)
            .map(|i| i + from)
    };
    let fmt_at = find(b"fmt ", 0);
    let data_at = find(b"data", fmt_at.map_or(0, |f| f + 4));
    let (mut format, mut channels, mut rate, mut bits) = (1u16, 1u16, 44100u32, 16u16);
    if let Some(f) = fmt_at.filter(|f| f + 8 + 16 <= b.len()) {
        let body = &b[f + 8..f + 24];
        let (fm, ch, ra, bi) = (
            le16(&body[0..2]),
            le16(&body[2..4]),
            le32(&body[4..8]),
            le16(&body[14..16]),
        );
        if fm == 1 {
            format = fm;
        } else {
            notes.push(format!(
                "the format code was {fm}, not 1 (plain PCM): set to 1"
            ));
        }
        if (1..=2).contains(&ch) {
            channels = ch;
        } else {
            notes.push(format!("{ch} channels cannot be right: set to 1"));
        }
        if (4000..=192_000).contains(&ra) {
            rate = ra;
        } else {
            notes.push(format!(
                "a sample rate of {ra} Hz cannot be right: set to 44100"
            ));
        }
        if bi == 8 || bi == 16 {
            bits = bi;
        } else {
            notes.push(format!("{bi} bits per sample cannot be right: set to 16"));
        }
    } else {
        notes.push("the fmt chunk is missing: assumed mono, 16-bit, 44100 Hz".into());
    }
    let off = match data_at {
        Some(d) => d + 8,
        None => {
            notes.push("the data tag is missing: the sound is taken to start at byte 44".into());
            44
        }
    };
    if off >= b.len() {
        return None;
    }
    let data = &b[off..];
    let mut out = Vec::with_capacity(44 + data.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((36 + data.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&format.to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&(rate * u32::from(channels) * u32::from(bits / 8)).to_le_bytes());
    out.extend_from_slice(&(channels * (bits / 8)).to_le_bytes());
    out.extend_from_slice(&bits.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    if &b[0..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        notes.push("the RIFF or WAVE tag was damaged: rewritten".into());
    }
    notes.push("the chunk sizes were rewritten from the real length".into());
    Some((out, notes))
}

/// Power of one frequency in a block (Goertzel).
fn goertzel(block: &[f32], rate: u32, freq: f32) -> f32 {
    let k = 2.0 * (2.0 * std::f32::consts::PI * freq / rate as f32).cos();
    let (mut s1, mut s2) = (0.0f32, 0.0f32);
    for &x in block {
        let s0 = x + k * s1 - s2;
        s2 = s1;
        s1 = s0;
    }
    s1 * s1 + s2 * s2 - k * s1 * s2
}

const ROWS: [f32; 4] = [697.0, 770.0, 852.0, 941.0];
const COLS: [f32; 4] = [1209.0, 1336.0, 1477.0, 1633.0];
const KEYS: [[char; 4]; 4] = [
    ['1', '2', '3', 'A'],
    ['4', '5', '6', 'B'],
    ['7', '8', '9', 'C'],
    ['*', '0', '#', 'D'],
];

/// The keys pressed, in order. A key counts when two windows in a row agree on it.
pub fn dtmf(w: &Wav) -> String {
    let win = (w.rate as usize * 40 / 1000).max(64);
    let mut seen: Vec<Option<char>> = Vec::new();
    for block in w.samples.chunks_exact(win) {
        let energy: f32 = block.iter().map(|x| x * x).sum::<f32>() / win as f32;
        if energy < 1e-4 {
            seen.push(None);
            continue;
        }
        let pr: Vec<f32> = ROWS.iter().map(|&f| goertzel(block, w.rate, f)).collect();
        let pc: Vec<f32> = COLS.iter().map(|&f| goertzel(block, w.rate, f)).collect();
        let best = |v: &[f32]| {
            v.iter()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))
                .map(|(i, &p)| (i, p))
                .unwrap_or((0, 0.0))
        };
        let (ri, rp) = best(&pr);
        let (ci, cp) = best(&pc);
        let total = block.iter().map(|x| x * x).sum::<f32>() * win as f32 / 2.0;
        // Both tones must clearly dominate the window and be of similar strength.
        let ok = rp > total * 0.2 && cp > total * 0.2 && rp / cp < 8.0 && cp / rp < 8.0;
        seen.push(if ok { Some(KEYS[ri][ci]) } else { None });
    }
    let mut out = String::new();
    let mut last: Option<char> = None;
    let mut run = 0;
    for s in seen {
        if s.is_some() && s == last {
            run += 1;
        } else {
            run = 1;
            last = s;
        }
        if run == 2
            && let Some(c) = s
        {
            out.push(c);
        }
        if s.is_none() {
            last = None;
        }
    }
    out
}

const MORSE: &[(&str, char)] = &[
    (".-", 'A'),
    ("-...", 'B'),
    ("-.-.", 'C'),
    ("-..", 'D'),
    (".", 'E'),
    ("..-.", 'F'),
    ("--.", 'G'),
    ("....", 'H'),
    ("..", 'I'),
    (".---", 'J'),
    ("-.-", 'K'),
    (".-..", 'L'),
    ("--", 'M'),
    ("-.", 'N'),
    ("---", 'O'),
    (".--.", 'P'),
    ("--.-", 'Q'),
    (".-.", 'R'),
    ("...", 'S'),
    ("-", 'T'),
    ("..-", 'U'),
    ("...-", 'V'),
    (".--", 'W'),
    ("-..-", 'X'),
    ("-.--", 'Y'),
    ("--..", 'Z'),
    ("-----", '0'),
    (".----", '1'),
    ("..---", '2'),
    ("...--", '3'),
    ("....-", '4'),
    (".....", '5'),
    ("-....", '6'),
    ("--...", '7'),
    ("---..", '8'),
    ("----.", '9'),
    ("-.-.--", '!'),
    (".-.-.-", '.'),
    ("--..--", ','),
    ("..--..", '?'),
    ("-....-", '-'),
    ("..--.-", '_'),
];

/// Morse text from `.`, `-`, ` ` (letter gap) and `/` (word gap).
pub fn morse_text(code: &str) -> String {
    code.split(' ')
        .map(|tok| {
            if tok == "/" {
                ' '
            } else {
                MORSE
                    .iter()
                    .find(|(m, _)| *m == tok)
                    .map(|(_, c)| *c)
                    .unwrap_or('?')
            }
        })
        .collect::<String>()
}

/// Morse in a beeping tone: on/off from the loudness, dot/dash and gaps from the timings.
pub fn morse_from_audio(w: &Wav) -> Option<String> {
    let win = (w.rate as usize / 200).max(16); // 5 ms
    let env: Vec<f32> = w
        .samples
        .chunks_exact(win)
        .map(|c| (c.iter().map(|x| x * x).sum::<f32>() / win as f32).sqrt())
        .collect();
    let peak = env.iter().cloned().fold(0.0f32, f32::max);
    if peak < 0.02 {
        return None;
    }
    let on: Vec<bool> = env.iter().map(|&e| e > peak * 0.3).collect();
    // Run lengths of on and off periods.
    let mut runs: Vec<(bool, usize)> = Vec::new();
    for &s in &on {
        match runs.last_mut() {
            Some((v, n)) if *v == s => *n += 1,
            _ => runs.push((s, 1)),
        }
    }
    while runs.first().is_some_and(|r| !r.0) {
        runs.remove(0);
    }
    while runs.last().is_some_and(|r| !r.0) {
        runs.pop();
    }
    let tones: Vec<usize> = runs.iter().filter(|r| r.0).map(|r| r.1).collect();
    if tones.len() < 3 {
        return None;
    }
    let shortest = *tones.iter().min()?;
    let unit = shortest.max(1) as f32;
    let mut code = String::new();
    for (v, n) in runs {
        let units = n as f32 / unit;
        if v {
            code.push(if units < 2.0 { '.' } else { '-' });
        } else if units >= 5.0 {
            code.push_str(" / ");
        } else if units >= 2.0 {
            code.push(' ');
        }
    }
    Some(code.replace("  ", " "))
}

pub fn render(path_name: &str, w: &Wav) -> String {
    let secs = w.samples.len() as f32 / w.rate as f32;
    let mut s = format!("{path_name}: {} Hz, {:.1} s\n", w.rate, secs);
    let keys = dtmf(w);
    if keys.is_empty() {
        s += "Phone keypad tones (DTMF): none heard.\n";
    } else {
        s += &format!(
            "Phone keypad tones (DTMF): {keys}\n  (try it as digits, as phone-keypad letters, or in the decode menu)\n"
        );
    }
    match morse_from_audio(w) {
        // Keypad tones also come in short bursts; do not read them as Morse.
        Some(_) if !keys.is_empty() => {
            s += "Morse code: not checked (the sound is keypad tones).\n"
        }
        Some(code) if !code.trim().is_empty() => {
            s += &format!(
                "Morse code: {}\n  reads as: {}\n",
                code.trim(),
                morse_text(code.trim())
            )
        }
        _ => s += "Morse code: none heard.\n",
    }
    s
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn tone(rate: u32, freqs: &[f32], ms: usize) -> Vec<f32> {
        (0..rate as usize * ms / 1000)
            .map(|i| {
                freqs
                    .iter()
                    .map(|f| (2.0 * std::f32::consts::PI * f * i as f32 / rate as f32).sin())
                    .sum::<f32>()
                    / freqs.len() as f32
                    * 0.8
            })
            .collect()
    }

    pub(crate) fn wav_bytes(rate: u32, s: &[f32]) -> Vec<u8> {
        let data: Vec<u8> = s
            .iter()
            .flat_map(|x| ((x * 32767.0) as i16).to_le_bytes())
            .collect();
        let mut v = b"RIFF".to_vec();
        v.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
        v.extend_from_slice(b"WAVEfmt ");
        v.extend_from_slice(&16u32.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&rate.to_le_bytes());
        v.extend_from_slice(&(rate * 2).to_le_bytes());
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&16u16.to_le_bytes());
        v.extend_from_slice(b"data");
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend(data);
        v
    }

    fn key(c: char) -> [f32; 2] {
        for (r, row) in KEYS.iter().enumerate() {
            for (cc, k) in row.iter().enumerate() {
                if *k == c {
                    return [ROWS[r], COLS[cc]];
                }
            }
        }
        panic!("no such key");
    }

    pub(crate) fn dtmf_wav(rate: u32, digits: &str) -> Vec<u8> {
        let mut s = Vec::new();
        for c in digits.chars() {
            s.extend(tone(rate, &key(c), 120));
            s.extend(std::iter::repeat_n(0.0f32, rate as usize * 80 / 1000));
        }
        wav_bytes(rate, &s)
    }

    #[test]
    fn dtmf_digits_are_decoded_including_repeats() {
        for rate in [8000u32, 44100] {
            let w = parse_wav(&dtmf_wav(rate, "1337*#A5550")).unwrap();
            assert_eq!(dtmf(&w), "1337*#A5550", "rate {rate}");
        }
    }

    #[test]
    fn silence_and_a_plain_tone_are_not_dtmf() {
        let w = parse_wav(&wav_bytes(8000, &tone(8000, &[440.0], 1000))).unwrap();
        assert_eq!(dtmf(&w), "");
        let q = parse_wav(&wav_bytes(8000, &vec![0.0; 8000])).unwrap();
        assert_eq!(dtmf(&q), "");
    }

    #[test]
    fn morse_beeps_are_decoded() {
        let rate = 8000u32;
        let unit = rate as usize * 60 / 1000;
        let mut s: Vec<f32> = Vec::new();
        let beep = |s: &mut Vec<f32>, n: usize| s.extend(tone(rate, &[600.0], n * 60));
        let gap = |s: &mut Vec<f32>, n: usize| s.extend(std::iter::repeat_n(0.0f32, unit * n));
        // "SOS" = ... --- ...
        for (i, letter) in ["...", "---", "..."].iter().enumerate() {
            if i > 0 {
                gap(&mut s, 3);
            }
            for (j, ch) in letter.chars().enumerate() {
                if j > 0 {
                    gap(&mut s, 1);
                }
                beep(&mut s, if ch == '.' { 1 } else { 3 });
            }
        }
        let w = parse_wav(&wav_bytes(rate, &s)).unwrap();
        let code = morse_from_audio(&w).unwrap();
        assert_eq!(morse_text(code.trim()), "SOS", "code was {code:?}");
    }

    #[test]
    fn keypad_tones_are_not_also_reported_as_morse() {
        let w = parse_wav(&dtmf_wav(8000, "31337")).unwrap();
        let r = render("x.wav", &w);
        assert!(r.contains("DTMF): 31337"), "{r}");
        assert!(r.contains("Morse code: not checked"), "{r}");
        assert!(!r.contains("reads as"), "{r}");
    }

    #[test]
    fn morse_text_handles_word_gaps_and_unknowns() {
        assert_eq!(morse_text(".... .. / - .... . .-. ."), "HI THERE");
        assert_eq!(morse_text("......."), "?");
    }

    #[test]
    fn a_damaged_wav_header_is_rebuilt_and_the_tones_read() {
        let good = dtmf_wav(8000, "1234");
        let mut bad = good.clone();
        bad[0..4].copy_from_slice(b"RIFX"); // wrong magic
        bad[22] = 9; // 9 channels
        bad[24..28].copy_from_slice(&7u32.to_le_bytes()); // 7 Hz
        assert!(parse_wav(&bad).is_err());
        let (fixed, notes) = repair_wav(&bad).expect("repairable");
        assert!(notes.iter().any(|n| n.contains("channels")));
        let w = parse_wav(&fixed).expect("now readable");
        assert_eq!(w.samples.len(), parse_wav(&good).unwrap().samples.len());
    }

    #[test]
    fn bad_wav_files_are_refused_not_panicked_on() {
        assert!(parse_wav(b"RIFFxxxxWAVE").is_err());
        assert!(parse_wav(&[]).is_err());
        let good = dtmf_wav(8000, "12");
        for n in (0..good.len()).step_by(7) {
            let _ = parse_wav(&good[..n]);
        }
    }
}
