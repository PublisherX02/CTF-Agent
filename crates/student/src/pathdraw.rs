//! Drawing data (the `d` of an SVG path: M, L, H, V, C, Q, Z) rendered as a picture, so that
//! text drawn as outlines can be read by an OCR program. Curves are drawn as short straight pieces.

use crate::synth::gray_png;

/// Does this text consist of path commands and numbers, and enough of them to be a drawing?
pub fn looks_like_path(text: &str) -> bool {
    let t = text.trim();
    if t.len() < 40 {
        return false;
    }
    let starts = t.starts_with(['M', 'm']);
    let ok = t.chars().all(|c| {
        c.is_ascii_digit() || c.is_whitespace() || "MmLlHhVvCcQqZzSsTtAa.,-+eE".contains(c)
    });
    starts && ok && t.matches(['L', 'l']).count() >= 4
}

fn numbers_and_commands(text: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_alphabetic() && c != b'e' && c != b'E' {
            out.push(Tok::Cmd(c as char));
            i += 1;
        } else if c.is_ascii_digit() || c == b'-' || c == b'+' || c == b'.' {
            let st = i;
            i += 1;
            while i < b.len()
                && (b[i].is_ascii_digit()
                    || b[i] == b'.'
                    || ((b[i] == b'e' || b[i] == b'E') && i + 1 < b.len())
                    || ((b[i] == b'-' || b[i] == b'+') && matches!(b[i - 1], b'e' | b'E')))
            {
                i += 1;
            }
            if let Ok(v) = text[st..i].parse::<f64>() {
                out.push(Tok::Num(v));
            }
        } else {
            i += 1;
        }
    }
    out
}

enum Tok {
    Cmd(char),
    Num(f64),
}

/// The closed outlines of a path, as lists of points.
pub fn outlines(text: &str) -> Vec<Vec<(f64, f64)>> {
    let toks = numbers_and_commands(text);
    let mut shapes: Vec<Vec<(f64, f64)>> = Vec::new();
    let mut cur: Vec<(f64, f64)> = Vec::new();
    let (mut x, mut y) = (0.0, 0.0);
    let (mut sx, mut sy) = (0.0, 0.0);
    let mut cmd = 'M';
    let mut i = 0;
    let num = |i: &mut usize| -> Option<f64> {
        if let Some(Tok::Num(v)) = toks.get(*i) {
            *i += 1;
            Some(*v)
        } else {
            None
        }
    };
    while i < toks.len() {
        if let Tok::Cmd(c) = toks[i] {
            cmd = c;
            i += 1;
            if matches!(c, 'Z' | 'z') {
                if cur.len() >= 3 {
                    shapes.push(std::mem::take(&mut cur));
                }
                cur.clear();
                x = sx;
                y = sy;
                continue;
            }
        }
        let rel = cmd.is_ascii_lowercase();
        let (ox, oy) = if rel { (x, y) } else { (0.0, 0.0) };
        match cmd.to_ascii_uppercase() {
            'M' | 'L' | 'T' => {
                let (Some(a), Some(b)) = (num(&mut i), num(&mut i)) else {
                    break;
                };
                x = ox + a;
                y = oy + b;
                if cmd.eq_ignore_ascii_case(&'M') {
                    if cur.len() >= 3 {
                        shapes.push(std::mem::take(&mut cur));
                    }
                    cur.clear();
                    sx = x;
                    sy = y;
                    cmd = if rel { 'l' } else { 'L' };
                }
                cur.push((x, y));
            }
            'H' => {
                let Some(a) = num(&mut i) else { break };
                x = ox + a;
                cur.push((x, y));
            }
            'V' => {
                let Some(b) = num(&mut i) else { break };
                y = oy + b;
                cur.push((x, y));
            }
            'C' | 'S' | 'Q' => {
                let need = match cmd.to_ascii_uppercase() {
                    'C' => 6,
                    _ => 4,
                };
                let mut v = Vec::new();
                for _ in 0..need {
                    match num(&mut i) {
                        Some(n) => v.push(n),
                        None => return shapes,
                    }
                }
                let p: Vec<(f64, f64)> = v.chunks(2).map(|c| (ox + c[0], oy + c[1])).collect();
                let p0 = (x, y);
                for s in 1..=8 {
                    let t = s as f64 / 8.0;
                    let u = 1.0 - t;
                    let pt = if need == 6 {
                        (
                            u * u * u * p0.0
                                + 3.0 * u * u * t * p[0].0
                                + 3.0 * u * t * t * p[1].0
                                + t * t * t * p[2].0,
                            u * u * u * p0.1
                                + 3.0 * u * u * t * p[0].1
                                + 3.0 * u * t * t * p[1].1
                                + t * t * t * p[2].1,
                        )
                    } else {
                        (
                            u * u * p0.0 + 2.0 * u * t * p[0].0 + t * t * p[1].0,
                            u * u * p0.1 + 2.0 * u * t * p[0].1 + t * t * p[1].1,
                        )
                    };
                    cur.push(pt);
                }
                let last = *p.last().unwrap_or(&p0);
                x = last.0;
                y = last.1;
            }
            'A' => {
                let mut v = Vec::new();
                for _ in 0..7 {
                    match num(&mut i) {
                        Some(n) => v.push(n),
                        None => return shapes,
                    }
                }
                let (nx, ny) = (ox + v[5], oy + v[6]);
                cur.extend(arc_points(
                    (x, y),
                    (nx, ny),
                    v[0],
                    v[1],
                    v[2],
                    v[3] != 0.0,
                    v[4] != 0.0,
                ));
                x = nx;
                y = ny;
            }
            _ => {
                i += 1;
            }
        }
    }
    if cur.len() >= 3 {
        shapes.push(cur);
    }
    shapes
}

/// Points along an SVG elliptical arc from `p0` to `p1` (endpoint form, W3C SVG 1.1 appendix F.6.5).
fn arc_points(
    p0: (f64, f64),
    p1: (f64, f64),
    rx: f64,
    ry: f64,
    rot_deg: f64,
    large: bool,
    sweep: bool,
) -> Vec<(f64, f64)> {
    let (mut rx, mut ry) = (rx.abs(), ry.abs());
    if (p0.0 - p1.0).abs() < 1e-12 && (p0.1 - p1.1).abs() < 1e-12 {
        return Vec::new();
    }
    if rx < 1e-9 || ry < 1e-9 {
        return vec![p1];
    }
    let phi = rot_deg.to_radians();
    let (cp, sp) = (phi.cos(), phi.sin());
    let (dx, dy) = ((p0.0 - p1.0) / 2.0, (p0.1 - p1.1) / 2.0);
    let (x1p, y1p) = (cp * dx + sp * dy, -sp * dx + cp * dy);
    let lam = x1p * x1p / (rx * rx) + y1p * y1p / (ry * ry);
    if lam > 1.0 {
        let k = lam.sqrt();
        rx *= k;
        ry *= k;
    }
    let num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p;
    let den = rx * rx * y1p * y1p + ry * ry * x1p * x1p;
    let mut co = (num / den).max(0.0).sqrt();
    if large == sweep {
        co = -co;
    }
    let (cxp, cyp) = (co * rx * y1p / ry, -co * ry * x1p / rx);
    let cx = cp * cxp - sp * cyp + (p0.0 + p1.0) / 2.0;
    let cy = sp * cxp + cp * cyp + (p0.1 + p1.1) / 2.0;
    let ang = |ux: f64, uy: f64, vx: f64, vy: f64| -> f64 {
        (ux * vy - uy * vx).atan2(ux * vx + uy * vy)
    };
    let th1 = ang(1.0, 0.0, (x1p - cxp) / rx, (y1p - cyp) / ry);
    let mut dth = ang(
        (x1p - cxp) / rx,
        (y1p - cyp) / ry,
        (-x1p - cxp) / rx,
        (-y1p - cyp) / ry,
    );
    if !sweep && dth > 0.0 {
        dth -= 2.0 * std::f64::consts::PI;
    } else if sweep && dth < 0.0 {
        dth += 2.0 * std::f64::consts::PI;
    }
    (1..=12)
        .map(|k| {
            let t = th1 + dth * k as f64 / 12.0;
            (
                cx + rx * t.cos() * cp - ry * t.sin() * sp,
                cy + rx * t.cos() * sp + ry * t.sin() * cp,
            )
        })
        .collect()
}

/// Fill the outlines (even-odd rule) black on white, scaled so the drawing is easy to read.
pub fn render(text: &str) -> Option<Vec<u8>> {
    let shapes = outlines(text);
    if shapes.is_empty() {
        return None;
    }
    let pts = shapes.iter().flatten();
    let (mut x0, mut y0, mut x1, mut y1) = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for &(x, y) in pts {
        x0 = x0.min(x);
        y0 = y0.min(y);
        x1 = x1.max(x);
        y1 = y1.max(y);
    }
    let (w, h) = ((x1 - x0).max(1e-6), (y1 - y0).max(1e-6));
    let scale = (200.0 / h).min(12000.0 / w).max(0.01);
    let pad = 20usize;
    let pw = (w * scale).ceil() as usize + 2 * pad;
    let ph = (h * scale).ceil() as usize + 2 * pad;
    if pw > 14000 || ph > 14000 {
        return None;
    }
    let mut px = vec![255u8; pw * ph];
    for row in 0..ph {
        let yy = (row as f64 - pad as f64 + 0.5) / scale + y0;
        let mut xs: Vec<f64> = Vec::new();
        for s in &shapes {
            for k in 0..s.len() {
                let (a, b) = (s[k], s[(k + 1) % s.len()]);
                if (a.1 <= yy) != (b.1 <= yy) {
                    xs.push(a.0 + (yy - a.1) / (b.1 - a.1) * (b.0 - a.0));
                }
            }
        }
        xs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        for pair in xs.chunks(2) {
            if pair.len() < 2 {
                break;
            }
            let c0 = (((pair[0] - x0) * scale) + pad as f64).max(0.0) as usize;
            let c1 = ((((pair[1] - x0) * scale) + pad as f64).max(0.0) as usize).min(pw);
            for c in c0..c1 {
                px[row * pw + c] = 0;
            }
        }
    }
    Some(gray_png(pw as u32, ph as u32, &px))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_square_path_is_recognised_and_drawn_black_inside() {
        let square = "M 0 0 L 10 0 L 10 10 L 0 10 Z M 20 0 L 30 0 L 30 10 L 20 10 Z M 40 0 L 50 0 L 50 10 L 40 10 Z";
        assert!(looks_like_path(square));
        assert!(!looks_like_path(
            "hello world, this is just a sentence of english words"
        ));
        let png = render(square).expect("drawn");
        assert_eq!(crate::triage::detect(&png), crate::triage::Kind::Png);
        assert_eq!(outlines(square).len(), 3);
    }

    #[test]
    fn arcs_are_drawn_as_curves() {
        // A half-disc: a line then a semicircle of radius 5 back to the start.
        let d = "M 0 0 L 10 0 A 5 5 0 0 1 0 0 Z M 20 0 L 30 0 L 30 10 L 20 10 Z M 40 0 L 50 0 L 50 10 L 40 10 Z";
        assert!(looks_like_path(d));
        let o = outlines(d);
        assert_eq!(o.len(), 3);
        assert!(o[0].len() > 10);
        // Every point of the arc lies on the circle of radius 5 around (5, 0).
        for p in &o[0][1..] {
            let r = ((p.0 - 5.0).powi(2) + p.1.powi(2)).sqrt();
            assert!((r - 5.0).abs() < 1e-6, "{p:?} r={r}");
        }
    }
}
