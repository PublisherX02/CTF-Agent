//! A text made of 0 and 1 can be a picture: one character per square. This turns such a text
//! into a PNG (and its inverse) so a QR-code reader can look at it.

use crate::synth::gray_png;

/// The squares of a 0/1 text, row by row (true = 1). Lines of equal length, or one long run whose
/// length is a perfect square.
pub fn parse(text: &str) -> Option<Vec<Vec<bool>>> {
    let lines: Vec<Vec<bool>> = text
        .lines()
        .map(|l| {
            l.chars()
                .filter(|c| !c.is_whitespace() && *c != ',')
                .map(|c| c == '1')
                .collect::<Vec<bool>>()
        })
        .filter(|l| !l.is_empty())
        .collect();
    if let Some(g) = parse_numbers(text) {
        return Some(g);
    }
    let only_bits = text
        .chars()
        .all(|c| matches!(c, '0' | '1') || c.is_whitespace() || c == ',');
    if !only_bits || lines.is_empty() {
        return None;
    }
    let w = lines[0].len();
    if lines.len() >= 15 && w >= 15 && lines.iter().all(|l| l.len() == w) && lines.len() <= 1000 {
        return Some(lines);
    }
    let all: Vec<bool> = lines.concat();
    let n = (all.len() as f64).sqrt().round() as usize;
    if n >= 15 && n * n == all.len() && n <= 1000 {
        return Some(all.chunks(n).map(|c| c.to_vec()).collect());
    }
    None
}

/// One whole number per line, each the bits of one row (a QR code stored as integers). The
/// grid is as wide as the number of lines when every number fits, otherwise as wide as the largest.
/// Bits are read from the high end; `mirrored` gives the other reading order.
fn parse_numbers(text: &str) -> Option<Vec<Vec<bool>>> {
    let nums: Vec<u128> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            if l.len() > 38 || !l.bytes().all(|c| c.is_ascii_digit()) {
                None
            } else {
                l.parse::<u128>().ok()
            }
        })
        .collect::<Option<Vec<_>>>()?;
    let n = nums.len();
    if !(15..=200).contains(&n) {
        return None;
    }
    let max = nums.iter().copied().max()?;
    let bits = (128 - max.leading_zeros()) as usize;
    let w = if bits <= n { n } else { bits };
    if w > 128 || nums.iter().all(|&v| v <= 1) {
        return None;
    }
    // Rows that need almost the full width show the numbers are bit rows, not counters.
    if bits + 3 < n {
        return None;
    }
    Some(
        nums.iter()
            .map(|&v| (0..w).map(|i| (v >> (w - 1 - i)) & 1 == 1).collect())
            .collect(),
    )
}

/// Every row read from the other end.
pub fn mirrored(g: &[Vec<bool>]) -> Vec<Vec<bool>> {
    g.iter()
        .map(|r| r.iter().rev().copied().collect())
        .collect()
}

/// Draw the squares (4 pixels each, with a white border) as a grayscale PNG.
pub fn render(grid: &[Vec<bool>], invert: bool) -> Vec<u8> {
    let scale = 4usize;
    let border = 4usize;
    let h = grid.len();
    let w = grid.iter().map(|r| r.len()).max().unwrap_or(0);
    let (pw, ph) = ((w + 2 * border) * scale, (h + 2 * border) * scale);
    let mut px = vec![255u8; pw * ph];
    for (y, row) in grid.iter().enumerate() {
        for (x, &v) in row.iter().enumerate() {
            // 1 is drawn dark, unless inverted
            if v != invert {
                for dy in 0..scale {
                    for dx in 0..scale {
                        px[((y + border) * scale + dy) * pw + (x + border) * scale + dx] = 0;
                    }
                }
            }
        }
    }
    gray_png(pw as u32, ph as u32, &px)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_and_square_runs_become_grids_and_other_text_does_not() {
        let line = "0".repeat(10) + &"1".repeat(5);
        let text = vec![line.clone(); 15].join("\n");
        let g = parse(&text).unwrap();
        assert_eq!((g.len(), g[0].len()), (15, 15));
        assert!(g[0][14] && !g[0][0]);
        let one = line.repeat(15);
        assert_eq!(parse(&one).unwrap().len(), 15);
        assert!(parse("flag{x}").is_none());
        assert!(parse("0101").is_none());
        assert!(parse("").is_none());
        let ragged = format!("{}\n{}", line, "01");
        assert!(parse(&ragged).is_none());
    }

    #[test]
    fn rendering_gives_a_png_that_triage_recognises() {
        let g = vec![vec![true, false]; 20];
        let p = render(&g, false);
        assert_eq!(crate::triage::detect(&p), crate::triage::Kind::Png);
        assert_ne!(render(&g, true), p);
    }

    #[test]
    fn lines_of_whole_numbers_become_bit_rows() {
        let text: String = (0..21u32)
            .map(|r| format!("{}\n", (1u32 << 20) | r))
            .collect();
        let g = parse(&text).expect("numbers as rows");
        assert_eq!((g.len(), g[0].len()), (21, 21));
        assert!(g[0][0] && g[5][0]);
        assert!(mirrored(&g)[0][20]);
        assert!(parse("1\n2\n3\n").is_none());
        let counters: String = (1..=40).map(|r| format!("{r}\n")).collect();
        assert!(parse(&counters).is_none());
    }
}
