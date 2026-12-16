//! Logisim circuit files (.circ): read the wires and gates, and find the input pins that make every
//! LED light. Challenges of the form "which input lights all the LEDs" are solved by trying every
//! assignment of the single-bit input pins (up to 22 of them).
//!
//! Geometry used (Logisim 2.7): a gate's output sits at the component location; its inputs sit to
//! the left, 10 pixels apart (odd counts include the middle row, even counts skip it). A pin, LED
//! or text label sits at its location. A 1-to-2 demultiplexer has its input at the location, its
//! select line 10 right and 20 down, and its outputs 30 right and 10 up/down.

use regex::Regex;
use std::collections::HashMap;

type Pt = (i32, i32);

#[derive(Debug, Clone)]
struct Comp {
    lib: String,
    name: String,
    loc: Pt,
    attrs: HashMap<String, String>,
}

#[derive(Debug)]
pub struct Circuit {
    comps: Vec<Comp>,
    wires: Vec<(Pt, Pt)>,
}

fn point(s: &str) -> Option<Pt> {
    let s = s.trim().trim_start_matches('(').trim_end_matches(')');
    let (a, b) = s.split_once(',')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

pub fn looks_like_circ(head: &[u8]) -> bool {
    let t = String::from_utf8_lossy(head);
    t.contains("<project") && t.contains("Logisim")
}

/// Read the first circuit of the file.
pub fn parse(text: &str) -> Option<Circuit> {
    let start = text.find("<circuit ")?;
    let end = text[start..]
        .find("</circuit>")
        .map_or(text.len(), |e| start + e);
    let body = &text[start..end];
    let tag = Regex::new(r#"<(/?)(\w+)([^>]*?)(/?)>"#).ok()?;
    let attr = Regex::new(r#"(\w+)="([^"]*)""#).ok()?;
    let mut comps = Vec::new();
    let mut wires = Vec::new();
    let mut cur: Option<Comp> = None;
    for c in tag.captures_iter(body) {
        let (closing, name, rest, selfclose) = (&c[1] == "/", &c[2], &c[3], &c[4] == "/");
        match (name, closing) {
            ("wire", false) => {
                let m: HashMap<_, _> = attr
                    .captures_iter(rest)
                    .map(|a| (a[1].to_string(), a[2].to_string()))
                    .collect();
                if let (Some(f), Some(t)) = (
                    m.get("from").and_then(|s| point(s)),
                    m.get("to").and_then(|s| point(s)),
                ) {
                    wires.push((f, t));
                }
            }
            ("comp", false) => {
                let m: HashMap<_, _> = attr
                    .captures_iter(rest)
                    .map(|a| (a[1].to_string(), a[2].to_string()))
                    .collect();
                if let Some(loc) = m.get("loc").and_then(|s| point(s)) {
                    let comp = Comp {
                        lib: m.get("lib").cloned().unwrap_or_default(),
                        name: m.get("name").cloned().unwrap_or_default(),
                        loc,
                        attrs: HashMap::new(),
                    };
                    if selfclose {
                        comps.push(comp);
                    } else {
                        cur = Some(comp);
                    }
                }
            }
            ("comp", true) => {
                if let Some(c) = cur.take() {
                    comps.push(c);
                }
            }
            ("a", false) => {
                if let Some(c) = cur.as_mut() {
                    let m: HashMap<_, _> = attr
                        .captures_iter(rest)
                        .map(|a| (a[1].to_string(), a[2].to_string()))
                        .collect();
                    if let (Some(n), Some(v)) = (m.get("name"), m.get("val")) {
                        c.attrs.insert(n.clone(), v.clone());
                    }
                }
            }
            _ => {}
        }
    }
    if comps.is_empty() {
        return None;
    }
    Some(Circuit { comps, wires })
}

struct Dsu(Vec<usize>);
impl Dsu {
    fn find(&mut self, x: usize) -> usize {
        if self.0[x] != x {
            let r = self.find(self.0[x]);
            self.0[x] = r;
        }
        self.0[x]
    }
    fn union(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        self.0[a] = b;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Op {
    And,
    Or,
    Not,
    Nand,
    Nor,
    Xor,
    Xnor,
    Odd,
    Even,
    Buf,
}

struct Gate {
    op: Op,
    ins: Vec<usize>, // net ids
    out: usize,
    /// All ones over the bus width (1 for a single wire).
    mask: u64,
}

/// A dot-matrix display whose inputs are columns (one bus per column, bit 0 = top row).
pub struct Matrix {
    cols: Vec<usize>, // net ids
    rows: u32,
}

struct Demux {
    input: usize,
    sel: usize,
    outs: [usize; 2],
}

pub struct Net {
    nets: usize,
    gates: Vec<Gate>,
    demuxes: Vec<Demux>,
    /// (net, label, bus width) of each input pin
    pins: Vec<(usize, String, u32)>,
    leds: Vec<usize>,
    matrix: Option<Matrix>,
}

fn gate_op(name: &str) -> Option<Op> {
    Some(match name {
        "AND Gate" => Op::And,
        "OR Gate" => Op::Or,
        "NOT Gate" => Op::Not,
        "NAND Gate" => Op::Nand,
        "NOR Gate" => Op::Nor,
        "XOR Gate" => Op::Xor,
        "XNOR Gate" => Op::Xnor,
        "Odd Parity" => Op::Odd,
        "Even Parity" => Op::Even,
        "Buffer" => Op::Buf,
        _ => return None,
    })
}

fn input_ys(n: i32) -> Vec<i32> {
    (0..n)
        .map(|i| {
            if n % 2 == 1 {
                (i - n / 2) * 10
            } else {
                (i - n / 2 + i32::from(i >= n / 2)) * 10
            }
        })
        .collect()
}

/// Labels near each pin: the number written next to it (a Text component) or the pin's own label.
fn pin_label(c: &Circuit, pin: &Comp) -> String {
    if let Some(l) = pin.attrs.get("label").filter(|l| !l.is_empty()) {
        return l.clone();
    }
    let mut best: Option<(i32, String)> = None;
    for t in c.comps.iter().filter(|t| t.name == "Text") {
        let Some(txt) = t.attrs.get("text") else {
            continue;
        };
        let d = (t.loc.0 - pin.loc.0).pow(2) + (t.loc.1 - pin.loc.1).pow(2);
        if best.as_ref().is_none_or(|b| d < b.0) {
            best = Some((d, txt.clone()));
        }
    }
    best.map(|b| b.1).unwrap_or_default()
}

pub fn build(c: &Circuit) -> Net {
    let mut ids: HashMap<Pt, usize> = HashMap::new();
    let id = |p: Pt, ids: &mut HashMap<Pt, usize>| -> usize {
        let n = ids.len();
        *ids.entry(p).or_insert(n)
    };
    for (a, b) in &c.wires {
        id(*a, &mut ids);
        id(*b, &mut ids);
    }
    // Pin locations are added as they are needed; collect wire end points first for geometry checks.
    let wire_points: std::collections::HashSet<Pt> = ids.keys().copied().collect();
    struct Pending {
        op: Op,
        ins: Vec<Pt>,
        out: Pt,
        width: u32,
    }
    let mut pend: Vec<Pending> = Vec::new();
    let mut demux_pts: Vec<(Pt, Pt, [Pt; 2])> = Vec::new();
    let mut pin_pts: Vec<(Pt, String, u32)> = Vec::new();
    let mut matrix_pts: Option<(Vec<Pt>, u32)> = None;
    let mut led_pts: Vec<Pt> = Vec::new();
    for comp in &c.comps {
        match (comp.lib.as_str(), comp.name.as_str()) {
            ("0", "Pin") => {
                let is_output = comp.attrs.get("output").is_some_and(|v| v == "true");
                if is_output {
                    led_pts.push(comp.loc);
                } else {
                    let w = comp
                        .attrs
                        .get("width")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(1u32)
                        .clamp(1, 63);
                    pin_pts.push((comp.loc, pin_label(c, comp), w));
                }
            }
            ("5", "LED") => led_pts.push(comp.loc),
            ("5", "DotMatrix") => {
                // Default shape: 5 columns of 7 rows; with the column input format the inputs sit
                // along the top edge, 10 pixels apart, starting at the component location.
                let attr = |k: &str, d: i32| -> i32 {
                    comp.attrs.get(k).and_then(|v| v.parse().ok()).unwrap_or(d)
                };
                let format = comp.attrs.get("inputtype").map_or("column", |v| v.as_str());
                if format == "column" {
                    let (cols, rows) = (attr("matrixcols", 5), attr("matrixrows", 7));
                    matrix_pts = Some((
                        (0..cols)
                            .map(|k| (comp.loc.0 + 10 * k, comp.loc.1))
                            .collect(),
                        rows.clamp(1, 63) as u32,
                    ));
                }
            }
            ("2", "Demultiplexer") => {
                let l = comp.loc;
                demux_pts.push((
                    l,
                    (l.0 + 10, l.1 + 20),
                    [(l.0 + 30, l.1 - 10), (l.0 + 30, l.1 + 10)],
                ));
            }
            (_, name) => {
                if let Some(op) = gate_op(name) {
                    let n: i32 = if op == Op::Not || op == Op::Buf {
                        1
                    } else {
                        comp.attrs
                            .get("inputs")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(5)
                    };
                    // Logisim's default gate is 50 wide (a NOT gate 30); a narrow one is 30. Inputs
                    // are 10 pixels apart on narrow gates and 20 on wide ones; negated and XOR
                    // gates have their inputs 10 to 20 pixels further left. The layout whose input
                    // rows meet the most wire end points is taken.
                    let size: i32 = comp
                        .attrs
                        .get("size")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(if n == 1 { 30 } else { 50 });
                    let mut xs = vec![size, size + 10, size + 20, 30, 40, 50, 60, 70];
                    xs.dedup();
                    let mut best = (0usize, size, 10i32);
                    for sp in [10, 20] {
                        let ys: Vec<i32> = input_ys(n).iter().map(|y| y / 10 * sp).collect();
                        for &x in &xs {
                            let hit = ys
                                .iter()
                                .filter(|&&y| {
                                    wire_points.contains(&(comp.loc.0 - x, comp.loc.1 + y))
                                })
                                .count();
                            if hit > best.0 {
                                best = (hit, x, sp);
                            }
                        }
                    }
                    let ys: Vec<i32> = input_ys(n).iter().map(|y| y / 10 * best.2).collect();
                    pend.push(Pending {
                        op,
                        ins: ys
                            .iter()
                            .map(|&y| (comp.loc.0 - best.1, comp.loc.1 + y))
                            .collect(),
                        out: comp.loc,
                        width: comp
                            .attrs
                            .get("width")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(1u32)
                            .clamp(1, 63),
                    });
                }
            }
        }
    }
    let mut all_pts: Vec<Pt> = Vec::new();
    for p in &pend {
        all_pts.extend(&p.ins);
        all_pts.push(p.out);
    }
    for d in &demux_pts {
        all_pts.push(d.0);
        all_pts.push(d.1);
        all_pts.extend(d.2);
    }
    all_pts.extend(pin_pts.iter().map(|p| p.0));
    if let Some((pts, _)) = &matrix_pts {
        all_pts.extend(pts);
    }
    all_pts.extend(&led_pts);
    for p in &all_pts {
        id(*p, &mut ids);
    }
    let mut dsu = Dsu((0..ids.len()).collect());
    for (a, b) in &c.wires {
        dsu.union(ids[a], ids[b]);
    }
    // A point that lies inside a wire (not at its end) joins that wire.
    let inside: Vec<(Pt, usize)> = ids.iter().map(|(p, i)| (*p, *i)).collect();
    for (a, b) in &c.wires {
        for (p, i) in &inside {
            let on_h = a.1 == b.1 && p.1 == a.1 && p.0 > a.0.min(b.0) && p.0 < a.0.max(b.0);
            let on_v = a.0 == b.0 && p.0 == a.0 && p.1 > a.1.min(b.1) && p.1 < a.1.max(b.1);
            if on_h || on_v {
                dsu.union(ids[a], *i);
            }
        }
    }
    let net_of = |p: Pt, dsu: &mut Dsu| dsu.find(ids[&p]);
    let gates = pend
        .iter()
        .map(|p| Gate {
            op: p.op,
            ins: p.ins.iter().map(|q| net_of(*q, &mut dsu)).collect(),
            out: net_of(p.out, &mut dsu),
            mask: (1u64 << p.width) - 1,
        })
        .collect();
    let demuxes = demux_pts
        .iter()
        .map(|d| Demux {
            input: net_of(d.0, &mut dsu),
            sel: net_of(d.1, &mut dsu),
            outs: [net_of(d.2[0], &mut dsu), net_of(d.2[1], &mut dsu)],
        })
        .collect();
    let pins = pin_pts
        .iter()
        .map(|(p, l, w)| (net_of(*p, &mut dsu), l.clone(), *w))
        .collect();
    let matrix = matrix_pts.map(|(pts, rows)| Matrix {
        cols: pts.iter().map(|p| net_of(*p, &mut dsu)).collect(),
        rows,
    });
    let leds = led_pts.iter().map(|p| net_of(*p, &mut dsu)).collect();
    Net {
        nets: ids.len(),
        gates,
        demuxes,
        pins,
        leds,
        matrix,
    }
}

impl Net {
    fn eval(&self, pins: &[u64]) -> Vec<Option<u64>> {
        let mut v: Vec<Option<u64>> = vec![None; self.nets];
        for (i, (n, _, w)) in self.pins.iter().enumerate() {
            v[*n] = Some(pins[i] & ((1u64 << w) - 1));
        }
        for _ in 0..(self.gates.len() + self.demuxes.len() + 2) {
            let mut changed = false;
            for g in &self.gates {
                let ins: Vec<u64> = g.ins.iter().filter_map(|&n| v[n]).collect();
                let r = if ins.is_empty() {
                    None
                } else {
                    let all = ins.iter().fold(g.mask, |a, &b| a & b);
                    let any = ins.iter().fold(0, |a, &b| a | b) & g.mask;
                    let odd = ins.iter().fold(0, |a, &b| a ^ b) & g.mask;
                    Some(match g.op {
                        Op::And => all,
                        Op::Nand => !all & g.mask,
                        Op::Or => any,
                        Op::Nor => !any & g.mask,
                        Op::Not => !ins[0] & g.mask,
                        Op::Buf => ins[0] & g.mask,
                        Op::Xor | Op::Odd => odd,
                        Op::Xnor | Op::Even => !odd & g.mask,
                    })
                };
                if r.is_some() && v[g.out] != r {
                    v[g.out] = r;
                    changed = true;
                }
            }
            for d in &self.demuxes {
                if let (Some(i), Some(s)) = (v[d.input], v[d.sel]) {
                    let (hot, cold) = if s & 1 == 1 {
                        (d.outs[1], d.outs[0])
                    } else {
                        (d.outs[0], d.outs[1])
                    };
                    if v[hot] != Some(i) || v[cold] != Some(0) {
                        v[hot] = Some(i);
                        v[cold] = Some(0);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        v
    }
}

pub struct Solution {
    /// Pin labels and the chosen values, in label order.
    pub ordered: Vec<(String, bool)>,
    pub solutions: usize,
    pub inputs: usize,
    pub leds: usize,
}

/// Find the input assignment that lights every LED. A pin that is 1 in some lit solutions and 0 in
/// others (it does not matter) is taken as 0.
pub fn solve(net: &Net) -> Option<Solution> {
    let k = net.pins.len();
    if k == 0 || k > 22 || net.leds.is_empty() || net.pins.iter().any(|p| p.2 != 1) {
        return None;
    }
    let mut seen_one = vec![false; k];
    let mut seen_zero = vec![false; k];
    let mut count = 0usize;
    for m in 0u32..(1 << k) {
        let bits: Vec<bool> = (0..k).map(|i| m >> i & 1 == 1).collect();
        let vals: Vec<u64> = bits.iter().map(|&b| u64::from(b)).collect();
        let v = net.eval(&vals);
        if net.leds.iter().all(|&l| v[l] == Some(1)) {
            count += 1;
            for i in 0..k {
                if bits[i] {
                    seen_one[i] = true;
                } else {
                    seen_zero[i] = true;
                }
            }
        }
    }
    if count == 0 {
        return None;
    }
    let mut ordered: Vec<(String, bool)> = net
        .pins
        .iter()
        .enumerate()
        .map(|(i, (_, l, _))| (l.clone(), seen_one[i] && !seen_zero[i]))
        .collect();
    ordered.sort_by_key(|(l, _)| l.parse::<i64>().unwrap_or(i64::MAX));
    Some(Solution {
        ordered,
        solutions: count,
        inputs: k,
        leds: net.leds.len(),
    })
}

/// What the dot matrix shows when every input pin is 0 (the state the file opens in), and the
/// patterns each row can reach: every output bit depends only on the same bit of the inputs, so a
/// row has at most 2^(number of pins) reachable column patterns.
fn show_matrix(net: &Net) -> String {
    let m = net.matrix.as_ref().expect("matrix");
    let zero = vec![0u64; net.pins.len()];
    let v = net.eval(&zero);
    let cols: Vec<Option<u64>> = m.cols.iter().map(|&n| v[n]).collect();
    let mut out = format!(
        "Circuit: a {}x{} dot matrix display fed by {} input pins (bus widths {:?}).\nDisplay with every input at 0 (bit 0 is the top row):\n",
        m.cols.len(),
        m.rows,
        net.pins.len(),
        net.pins.iter().map(|p| p.2).collect::<Vec<_>>()
    );
    for r in 0..m.rows {
        let line: String = cols
            .iter()
            .map(|c| match c {
                Some(x) if (x >> r) & 1 == 1 => '#',
                Some(_) => '.',
                None => '?',
            })
            .collect();
        out += &format!("  {line}\n");
    }
    // Which column patterns can one row show, over all settings of one bit of every pin?
    let k = net.pins.len();
    if k > 0 && k <= 16 {
        let mut reach: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
        for mask in 0u32..(1 << k) {
            let vals: Vec<u64> = (0..k).map(|i| u64::from(mask >> i & 1)).collect();
            let r = net.eval(&vals);
            if let Some(pat) = m
                .cols
                .iter()
                .map(|&n| r[n].map(|x| (x & 1) as u8))
                .collect::<Option<Vec<u8>>>()
            {
                reach.insert(pat);
            }
        }
        out += &format!(
            "Each row can show {} of {} possible column patterns.\n",
            reach.len(),
            1u32 << m.cols.len().min(20)
        );
    }
    out
}

/// Text report; `format` is the flag shape named next to the file (e.g. "Securinets"), if any.
pub fn analyse(text: &str, flag_word: Option<&str>) -> String {
    let Some(c) = parse(text) else {
        return "not a readable Logisim circuit\n".into();
    };
    let net = build(&c);
    if net.matrix.is_some() {
        return show_matrix(&net);
    }
    match solve(&net) {
        Some(s) => {
            let bits: String = s
                .ordered
                .iter()
                .map(|(_, b)| if *b { '1' } else { '0' })
                .collect();
            let mut out = format!(
                "Circuit: {} input pins, {} LEDs; {} input settings light every LED. Inputs in label order: {bits}\n",
                s.inputs, s.leds, s.solutions
            );
            if let Some(w) = flag_word {
                out += &format!("Circuit flag: {w}{{{bits}}}\n");
            }
            out
        }
        None => format!(
            "Circuit: {} input pins, {} LEDs; no setting of the single-bit inputs lights every LED (or the circuit uses parts this reader does not know).\n",
            net.pins.len(),
            net.leds.len()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// in1 -> NOT -> AND <- in2, AND -> LED. The only lit setting is in1 = 0, in2 = 1.
    const CIRC: &str = r#"<?xml version="1.0"?>
<project source="2.7.1" version="1.0">
This file is intended to be loaded by Logisim (http://www.cburch.com/logisim/).
  <circuit name="main">
    <comp lib="0" loc="(50,100)" name="Pin"><a name="tristate" val="false"/></comp>
    <comp lib="0" loc="(50,140)" name="Pin"><a name="tristate" val="false"/></comp>
    <comp lib="6" loc="(30,100)" name="Text"><a name="text" val="1"/></comp>
    <comp lib="6" loc="(30,140)" name="Text"><a name="text" val="2"/></comp>
    <comp lib="1" loc="(120,100)" name="NOT Gate"/>
    <comp lib="1" loc="(220,120)" name="AND Gate"><a name="inputs" val="2"/></comp>
    <comp lib="5" loc="(260,120)" name="LED"/>
    <wire from="(50,100)" to="(90,100)"/>
    <wire from="(120,100)" to="(160,100)"/>
    <wire from="(160,100)" to="(160,110)"/>
    <wire from="(160,110)" to="(190,110)"/>
    <wire from="(50,140)" to="(190,140)"/>
    <wire from="(190,140)" to="(190,130)"/>
    <wire from="(220,120)" to="(260,120)"/>
  </circuit>
</project>"#;

    #[test]
    fn a_small_circuit_is_solved_and_wrapped_in_the_named_flag_shape() {
        assert!(looks_like_circ(CIRC.as_bytes()));
        let r = analyse(CIRC, Some("Securinets"));
        assert!(r.contains("Inputs in label order: 01"), "{r}");
        assert!(r.contains("Circuit flag: Securinets{01}"), "{r}");
        assert!(r.contains("1 input settings"), "{r}");
    }

    #[test]
    fn a_circuit_that_cannot_light_gives_a_plain_report() {
        let c = CIRC.replace("<comp lib=\"1\" loc=\"(120,100)\" name=\"NOT Gate\"/>", "");
        let r = analyse(&c, None);
        assert!(r.starts_with("Circuit:"), "{r}");
    }

    /// A 7-bit pin through a NOT gate into the first column of a dot matrix.
    #[test]
    fn a_dot_matrix_shows_the_bus_it_is_fed() {
        let c = r#"<project source="2.7.1">Logisim
  <circuit name="main">
    <comp lib="0" loc="(50,100)" name="Pin"><a name="width" val="7"/><a name="label" val="1"/></comp>
    <comp lib="1" loc="(120,100)" name="NOT Gate"><a name="width" val="7"/></comp>
    <comp lib="5" loc="(200,100)" name="DotMatrix"/>
    <wire from="(50,100)" to="(90,100)"/>
    <wire from="(120,100)" to="(200,100)"/>
  </circuit>
</project>"#;
        let r = analyse(c, None);
        assert!(r.contains("5x7 dot matrix"), "{r}");
        assert_eq!(r.matches("  #????").count(), 7, "{r}");
        assert!(r.contains("Each row can show"), "{r}");
    }
}
