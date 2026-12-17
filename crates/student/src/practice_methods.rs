//! Small offline commands for the "Methods" lessons: each does one step of a published
//! technique, so the student can see how it works.

const ENGLISH: [f64; 26] = [
    8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41, 6.75, 7.51,
    1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07,
];

fn letters(data: &[u8]) -> Vec<u8> {
    data.iter()
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| b.to_ascii_lowercase() - b'a')
        .collect()
}

fn counts(l: &[u8]) -> [usize; 26] {
    let mut n = [0; 26];
    for &c in l {
        n[c as usize] += 1;
    }
    n
}

fn letter(i: usize) -> char {
    (b'a' + i as u8) as char
}

pub fn freq(data: &[u8]) -> String {
    let l = letters(data);
    let n = counts(&l);
    let mut order: Vec<usize> = (0..26).filter(|&i| n[i] > 0).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(n[i]));
    let Some(&top) = order.first() else {
        return "No letters in this file.".into();
    };
    let mut s = format!("{} letters. The commonest:\n", l.len());
    for &i in order.iter().take(8) {
        let share = 100.0 * n[i] as f64 / l.len() as f64;
        let bar = "#".repeat(share as usize);
        s += &format!("  {}  {share:5.1}%  {bar}\n", letter(i));
    }
    let shift = (top + 26 - 4) % 26;
    s += &format!(
        "In English e is commonest. If '{}' stands for e, the text was shifted by {shift}.",
        letter(top)
    );
    s
}

/// The chance that two letters picked from the same column are alike, averaged over columns.
fn coincidence(l: &[u8], key: usize) -> f64 {
    let mut total = 0.0;
    for column in 0..key {
        let part: Vec<u8> = l.iter().skip(column).step_by(key).copied().collect();
        let size = part.len() as f64;
        if size > 1.0 {
            let alike: usize = counts(&part).iter().map(|&n| n * n.saturating_sub(1)).sum();
            total += alike as f64 / (size * (size - 1.0));
        }
    }
    total / key as f64
}

pub fn keylen(data: &[u8]) -> String {
    let l = letters(data);
    let mut s = String::from("key length   index of coincidence (English is near 0.066)\n");
    for key in 1..=10 {
        let ic = coincidence(&l, key);
        let bar = "#".repeat((ic * 400.0) as usize);
        s += &format!("  {key:2}         {ic:.3}  {bar}\n");
    }
    s + "Look for the first length that jumps up to the English value."
}

/// For a key of the given length, the shift of each column that makes it look most like English.
pub fn vkey(data: &[u8], key: usize) -> String {
    let l = letters(data);
    if key == 0 || key > 20 || l.len() < key * 8 {
        return "Give a key length from 1 to 20, for a long enough text.".into();
    }
    let word: String = (0..key)
        .map(|column| {
            let part: Vec<u8> = l.iter().skip(column).step_by(key).copied().collect();
            let n = counts(&part);
            let misfit = |shift: usize| -> f64 {
                (0..26)
                    .map(|i| {
                        let want = ENGLISH[i] / 100.0 * part.len() as f64;
                        let got = n[(i + shift) % 26] as f64;
                        (got - want) * (got - want) / want
                    })
                    .sum()
            };
            let best = (0..26)
                .min_by(|&a, &b| misfit(a).total_cmp(&misfit(b)))
                .unwrap_or(0);
            letter(best)
        })
        .collect();
    format!("Most likely key: {word}\nNow try: vigenere FILE {word}")
}

/// XOR two ciphertexts made with one pad, then slide a guessed word along the result.
pub fn crib(a: &[u8], b: &[u8], word: &[u8]) -> String {
    let both: Vec<u8> = a.iter().zip(b).map(|(x, y)| x ^ y).collect();
    if word.is_empty() || word.len() > both.len() {
        return "Give a word no longer than the messages.".into();
    }
    let mut s = String::from("place : what the other message says there, if your guess is right\n");
    let mut found = 0;
    for at in 0..=both.len() - word.len() {
        let other: Vec<u8> = word.iter().zip(&both[at..]).map(|(w, x)| w ^ x).collect();
        let readable = |c: &u8| c.is_ascii_lowercase() || b" _{}".contains(c);
        if other.iter().all(readable) {
            s += &format!("  {at:3} : {}\n", String::from_utf8_lossy(&other));
            found += 1;
        }
    }
    if found == 0 {
        s += "  (nowhere: that word is probably in neither message)";
    }
    s.trim_end().to_string()
}

/// Keep, at every place, the character most of the readings agree on.
pub fn vote(readings: &[Vec<u8>]) -> String {
    let length = readings.iter().map(Vec::len).max().unwrap_or(0);
    let agreed: Vec<u8> = (0..length)
        .filter_map(|i| {
            let here: Vec<u8> = readings.iter().filter_map(|r| r.get(i).copied()).collect();
            here.iter()
                .copied()
                .max_by_key(|c| here.iter().filter(|x| *x == c).count())
        })
        .collect();
    format!(
        "Agreed reading: {}",
        String::from_utf8_lossy(&agreed).trim_end()
    )
}

/// The numbers written after `name =` in a text.
fn values(data: &[u8], name: &str) -> Vec<u128> {
    String::from_utf8_lossy(data)
        .lines()
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| k.trim() == name)
        .flat_map(|(_, v)| v.split(',').filter_map(|x| x.trim().parse().ok()))
        .collect()
}

fn gcd(a: u128, b: u128) -> u128 {
    if b == 0 { a } else { gcd(b, a % b) }
}

pub fn gcd_of(data: &[u8]) -> String {
    match (values(data, "n1").first(), values(data, "n2").first()) {
        (Some(&a), Some(&b)) => {
            let p = gcd(a, b);
            if p > 1 {
                format!("gcd(n1, n2) = {p}\nThe two keys share this prime.")
            } else {
                "gcd(n1, n2) = 1: these two share nothing.".into()
            }
        }
        _ => "The file needs lines 'n1 = ...' and 'n2 = ...'.".into(),
    }
}

/// The inverse of `a` modulo `m`, by the extended Euclidean method.
pub fn inverse(a: u128, m: u128) -> Option<u128> {
    let (mut t, mut next, mut r, mut rest) = (0i128, 1i128, m as i128, (a % m) as i128);
    while rest != 0 {
        let q = r / rest;
        (t, next) = (next, t - q * next);
        (r, rest) = (rest, r - q * rest);
    }
    (r == 1).then(|| t.rem_euclid(m as i128) as u128)
}

/// `base` to the power `exp`, modulo `m`. `m` must be below 2^64, so no product overflows.
pub fn power(base: u128, mut exp: u128, m: u128) -> u128 {
    let (mut result, mut b) = (1u128, base % m);
    while exp > 0 {
        if exp & 1 == 1 {
            result = result * b % m;
        }
        b = b * b % m;
        exp >>= 1;
    }
    result
}

/// The bytes of a number, most significant first, without leading zeros.
fn bytes_of(n: u128) -> Vec<u8> {
    n.to_be_bytes()
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect()
}

/// Decrypt toy RSA once one prime of `n1` is known.
pub fn rsa(data: &[u8], p: &str) -> String {
    let (n, e, c) = (values(data, "n1"), values(data, "e"), values(data, "c"));
    let (Some(&n), Some(&e)) = (n.first(), e.first()) else {
        return "The file needs n1, e and c.".into();
    };
    let Ok(p) = p.parse::<u128>() else {
        return "Give the prime as a number.".into();
    };
    if n >= 1 << 64 || p <= 1 || p >= n || n % p != 0 {
        return "That number does not divide n1.".into();
    }
    let q = n / p;
    let Some(d) = inverse(e, (p - 1) * (q - 1)) else {
        return "e has no inverse here.".into();
    };
    let plain: Vec<u8> = c.iter().flat_map(|&c| bytes_of(power(c, d, n))).collect();
    format!(
        "q = n1 / p = {q}\nprivate exponent d = {d}\nmessage: {}",
        String::from_utf8_lossy(&plain)
    )
}

pub fn cuberoot(data: &[u8]) -> String {
    let c = values(data, "c");
    if c.is_empty() {
        return "The file needs a line 'c = ...'.".into();
    }
    let mut plain = Vec::new();
    for &x in &c {
        let (mut low, mut high) = (0u128, 1u128 << 43);
        while low < high {
            let mid = (low + high).div_ceil(2);
            match mid.checked_pow(3) {
                Some(v) if v <= x => low = mid,
                _ => high = mid - 1,
            }
        }
        if low.pow(3) != x {
            return format!("{x} is not an exact cube.");
        }
        plain.extend(bytes_of(low));
    }
    format!(
        "Each number is an exact cube.\nmessage: {}",
        String::from_utf8_lossy(&plain)
    )
}

/// Bits of surprise per byte, block by block: random and packed data score high, text low.
pub fn entropy(data: &[u8]) -> String {
    const BLOCK: usize = 512;
    let mut s = String::from("offset     bits per byte (0 to 8)\n");
    for (i, block) in data.chunks(BLOCK).enumerate().take(64) {
        let mut n = [0usize; 256];
        for &b in block {
            n[b as usize] += 1;
        }
        let h: f64 = n
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / block.len() as f64;
                -p * p.log2()
            })
            .sum();
        let bar = "#".repeat((h * 4.0) as usize);
        s += &format!("{:#07x}    {h:4.1}  {bar}\n", i * BLOCK);
    }
    s.trim_end().to_string()
}

/// Files inside a file, found by the bytes each kind starts and ends with.
pub fn carve(data: &[u8]) -> Vec<(usize, &'static str, &[u8])> {
    let kinds: [(&[u8], &[u8], usize, &str); 2] = [
        (b"\x89PNG\r\n\x1a\n", b"IEND\xae\x42\x60\x82", 0, "png"),
        (b"PK\x03\x04", b"PK\x05\x06", 18, "zip"),
    ];
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let mut out = Vec::new();
    for (head, tail, after, ext) in kinds {
        let mut at = 0;
        while let Some(start) = find(&data[at..], head).map(|i| at + i) {
            let Some(end) = find(&data[start..], tail).map(|i| start + i + tail.len() + after)
            else {
                break;
            };
            let end = end.min(data.len());
            out.push((start, ext, &data[start..end]));
            at = end;
        }
    }
    out.sort_by_key(|f| f.0);
    out
}

/// Kasiski's test: groups of letters that appear twice, and how far apart they are.
pub fn repeats(data: &[u8]) -> String {
    let l = letters(data);
    const SIZE: usize = 5;
    let mut first = std::collections::HashMap::new();
    let mut found: Vec<(String, usize)> = Vec::new();
    for (at, group) in l.windows(SIZE).enumerate() {
        let start = *first.entry(group).or_insert(at);
        if at >= start + SIZE {
            let text: String = group.iter().map(|&c| letter(c as usize)).collect();
            found.push((text, at - start));
        }
    }
    if found.is_empty() {
        return "No group of five letters appears twice.".into();
    }
    let mut s = String::from("repeated group   distance between the two\n");
    for (text, gap) in found.iter().take(8) {
        s += &format!("  {text}          {gap}\n");
    }
    s += "\nhow many of the distances each length divides\n";
    for key in 2..=10 {
        let n = found.iter().filter(|(_, gap)| gap % key == 0).count();
        let share = 100 * n / found.len();
        s += &format!("  {key:2}   {share:3}%  {}\n", "#".repeat(share / 4));
    }
    s + "The key length divides (nearly) all of them; pick the longest that does."
}

/// Two messages of the same text under one `n` with two exponents.
pub fn common(data: &[u8]) -> String {
    let get = |name: &str| values(data, name);
    let (n, e1, e2) = (get("n"), get("e1"), get("e2"));
    let (c1, c2) = (get("c1"), get("c2"));
    let (Some(&n), Some(&e1), Some(&e2)) = (n.first(), e1.first(), e2.first()) else {
        return "The file needs n, e1, e2, c1 and c2.".into();
    };
    if n >= 1 << 64 || e2 < 2 || c1.len() != c2.len() || c1.is_empty() {
        return "These numbers do not fit this method.".into();
    }
    // a*e1 + b*e2 = 1, with a positive and b = -k.
    let Some(a) = inverse(e1, e2) else {
        return "e1 and e2 share a factor, so the method does not apply.".into();
    };
    let k = (a * e1 - 1) / e2;
    let mut plain = Vec::new();
    for (&x, &y) in c1.iter().zip(&c2) {
        let Some(y_inverse) = inverse(y, n) else {
            return "A ciphertext shares a factor with n.".into();
        };
        plain.extend(bytes_of(power(x, a, n) * power(y_inverse, k, n) % n));
    }
    format!(
        "{a} x {e1} - {k} x {e2} = 1\nso m = c1^{a} x c2^(-{k}) mod n\nmessage: {}",
        String::from_utf8_lossy(&plain)
    )
}

fn root(n: u128) -> u128 {
    let (mut low, mut high) = (0u128, 1u128 << 64);
    while low < high {
        let mid = (low + high).div_ceil(2);
        match mid.checked_mul(mid) {
            Some(v) if v <= n => low = mid,
            _ => high = mid - 1,
        }
    }
    low
}

/// Wiener's attack: when d is small, k/d shows up among the continued-fraction steps of e/n.
pub fn wiener(data: &[u8]) -> String {
    let (n, e, c) = (values(data, "n"), values(data, "e"), values(data, "c"));
    let (Some(&n), Some(&e)) = (n.first(), e.first()) else {
        return "The file needs n, e and c.".into();
    };
    if n >= 1 << 64 || e >= n {
        return "These numbers do not fit this method.".into();
    }
    let (mut a, mut b) = (e, n);
    let (mut k0, mut k1, mut d0, mut d1) = (0u128, 1u128, 1u128, 0u128);
    let mut tried = 0;
    while b != 0 {
        let q = a / b;
        (a, b) = (b, a % b);
        (k0, k1) = (k1, q * k1 + k0);
        (d0, d1) = (d1, q * d1 + d0);
        tried += 1;
        let (k, d) = (k1, d1);
        if k == 0 || d >= 1 << 32 || (e * d - 1) % k != 0 {
            continue;
        }
        // phi = (p-1)(q-1) gives p + q, and with p*q = n, both primes.
        let phi = (e * d - 1) / k;
        let Some(sum) = (n + 1).checked_sub(phi) else {
            continue;
        };
        let Some(square) = (sum * sum).checked_sub(4 * n) else {
            continue;
        };
        let r = root(square);
        if r * r != square {
            continue;
        }
        let (p, q) = ((sum + r) / 2, (sum - r) / 2);
        if p * q != n || q < 2 {
            continue;
        }
        let plain: Vec<u8> = c.iter().flat_map(|&c| bytes_of(power(c, d, n))).collect();
        return format!(
            "Fraction number {tried} of e/n works: d = {d}\np = {p}, q = {q}\nmessage: {}",
            String::from_utf8_lossy(&plain)
        );
    }
    "No fraction works: d is not small enough for this method.".into()
}

/// The pairs-of-values idea: hiding in the lowest bit moves a value only between 2k and 2k+1,
/// so after hiding, the two counts of each pair come out nearly the same.
pub fn pairs(values: &[u8]) -> String {
    let mut n = [0usize; 256];
    for &v in values {
        n[v as usize] += 1;
    }
    let used: Vec<usize> = (0..128).filter(|k| n[2 * k] + n[2 * k + 1] > 0).collect();
    if used.is_empty() {
        return "No pixels to count.".into();
    }
    let mut most: Vec<usize> = used.clone();
    most.sort_by_key(|&k| std::cmp::Reverse(n[2 * k] + n[2 * k + 1]));
    let mut s = String::from("value pair    times each was seen\n");
    for &k in most.iter().take(6) {
        s += &format!(
            "  {:3} / {:3}   {:4} / {:4}\n",
            2 * k,
            2 * k + 1,
            n[2 * k],
            n[2 * k + 1]
        );
    }
    let apart: usize = used.iter().map(|&k| n[2 * k].abs_diff(n[2 * k + 1])).sum();
    let share = 100.0 * apart as f64 / values.len() as f64;
    s += &format!(
        "Over all pairs the two counts differ by {share:.0}% of the pixels.\n\
         Near 0% means the pairs were evened out, as hiding does. Far from 0% means they were not."
    );
    s
}
