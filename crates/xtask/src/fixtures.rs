//! Made-up challenges for the self-test. Each hides a known answer; the tool entries say which
//! answer must show up. Files that Rust can build are built here; the rest use the same
//! programs a student would use (steghide, ffmpeg, gcc, mkfs...) and are skipped with a note
//! when the program is missing.

use anyhow::{Context, Result};
use ctfa_student::synth;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn run(cmd: &str, args: &[&str], stdin: Option<&[u8]>, cwd: &Path) -> Result<()> {
    let mut c = Command::new(cmd);
    c.args(args)
        .current_dir(cwd)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if stdin.is_some() {
        c.stdin(Stdio::piped());
    }
    let mut child = c.spawn().with_context(|| format!("starting {cmd}"))?;
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(data)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        anyhow::bail!(
            "{cmd} failed: {}",
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .next()
                .unwrap_or("")
        );
    }
    Ok(())
}

/// Run an outside program; a failure is a note, not an error.
fn optional(what: &str, cmd: &str, args: &[&str], cwd: &Path) {
    if let Err(e) = run(cmd, args, None, cwd) {
        println!("skipped {what}: {e}");
    }
}

// ---------- text-based challenges ----------

/// Intel HEX records (16 data bytes each) for `data`, starting at address 0.
fn ihex_text(data: &[u8]) -> String {
    let mut s = String::new();
    let rec = |addr: u16, ty: u8, d: &[u8]| {
        let mut raw = vec![d.len() as u8, (addr >> 8) as u8, addr as u8, ty];
        raw.extend_from_slice(d);
        let sum = raw.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        raw.push(0u8.wrapping_sub(sum));
        format!(
            ":{}\n",
            raw.iter().map(|b| format!("{b:02X}")).collect::<String>()
        )
    };
    for (i, c) in data.chunks(16).enumerate() {
        s += &rec((i * 16) as u16, 0, c);
    }
    s += &rec(0, 1, &[]);
    s
}

/// The bytes as one long line of 0 and 1.
fn bits_text(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:08b}")).collect::<String>() + "\n"
}

/// An English paragraph with a flag, every letter moved forward by 7 (a Caesar cipher).
fn caesar_text() -> String {
    let plain = "The old lighthouse keeper climbed the spiral staircase every evening to light the great lamp, \
        and the ships that passed in the dark trusted that small flame to guide them safely past the rocks. \
        Nobody in the village ever thanked him, but when the storms came they all slept soundly knowing the light was burning. \
        The secret of the harbour was never the lamp itself but the habit of the man who tended it, and the proof is flag{caesar_is_old} for anyone who looks.";
    plain
        .chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 7) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 7) % 26 + b'A') as char,
            _ => c,
        })
        .collect::<String>()
        + "\n"
}

// ---------- packet captures ----------

fn checksum(b: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in b.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], ttl: u8, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0, 0, 0, 0, 1, 0, 0, ttl, proto, 0, 0];
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let total = (20 + payload.len()) as u16;
    h[2..4].copy_from_slice(&total.to_be_bytes());
    let c = checksum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

fn eth(ip: &[u8]) -> Vec<u8> {
    let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
    f.extend_from_slice(ip);
    f
}

fn udp(sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
    let mut u = sport.to_be_bytes().to_vec();
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    u
}

fn tcp(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut t = sport.to_be_bytes().to_vec();
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    t.extend_from_slice(data);
    t
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    m
}

fn icmp_echo(seq: u16) -> Vec<u8> {
    let mut m = vec![8, 0, 0, 0, 0, 1];
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(b"ping");
    let c = checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    for (i, f) in frames.iter().enumerate() {
        v.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(f.len() as u32).to_le_bytes());
        v.extend_from_slice(&(f.len() as u32).to_le_bytes());
        v.extend_from_slice(f);
    }
    v
}

fn capture_http_dns() -> Vec<u8> {
    let (c, s) = ([10, 0, 0, 5], [10, 0, 0, 9]);
    let req = b"GET /secret HTTP/1.1\r\nHost: files.ctf.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nflag{pcap_http}\n";
    let (sc, ss) = (1000u32, 5000u32);
    let t = |sp, dp, seq, ack, fl, d: &[u8], from_c: bool| {
        let (a, b) = if from_c { (c, s) } else { (s, c) };
        eth(&ipv4(6, a, b, 64, &tcp(sp, dp, seq, ack, fl, d)))
    };
    pcap(&[
        eth(&ipv4(
            17,
            c,
            [10, 0, 0, 1],
            64,
            &udp(5353, 53, &dns_query("tunnel.flag-ctf.test")),
        )),
        t(40000, 80, sc, 0, 0x02, b"", true),
        t(80, 40000, ss, sc + 1, 0x12, b"", false),
        t(40000, 80, sc + 1, ss + 1, 0x10, b"", true),
        t(40000, 80, sc + 1, ss + 1, 0x18, req, true),
        t(
            80,
            40000,
            ss + 1,
            sc + 1 + req.len() as u32,
            0x18,
            resp,
            false,
        ),
        t(
            40000,
            80,
            sc + 1 + req.len() as u32,
            ss + 1 + resp.len() as u32,
            0x10,
            b"",
            true,
        ),
    ])
}

fn capture_exfil() -> Vec<u8> {
    let (c, s) = ([10, 0, 0, 5], [10, 0, 0, 1]);
    let mut frames = vec![
        eth(&ipv4(
            17,
            c,
            s,
            64,
            &udp(5353, 53, &dns_query("ZmxhZ3tkbnNf.exfil.test")),
        )),
        eth(&ipv4(
            17,
            c,
            s,
            64,
            &udp(5354, 53, &dns_query("ZXhmaWx9.exfil.test")),
        )),
    ];
    for (i, ttl) in [73u8, 67, 77, 80].iter().enumerate() {
        frames.push(eth(&ipv4(1, c, s, *ttl, &icmp_echo(i as u16))));
    }
    pcap(&frames)
}

// ---------- weak RSA key ----------

fn mulmod(a: u64, b: u64, m: u64) -> u64 {
    ((u128::from(a) * u128::from(b)) % u128::from(m)) as u64
}
fn powmod(mut b: u64, mut e: u64, m: u64) -> u64 {
    let mut r = 1u64;
    b %= m;
    while e > 0 {
        if e & 1 == 1 {
            r = mulmod(r, b, m);
        }
        b = mulmod(b, b, m);
        e >>= 1;
    }
    r
}
fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for p in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        if n.is_multiple_of(p) {
            return n == p;
        }
    }
    let (mut d, mut s) = (n - 1, 0);
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    'w: for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let mut x = powmod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 0..s - 1 {
            x = mulmod(x, x, n);
            if x == n - 1 {
                continue 'w;
            }
        }
        return false;
    }
    true
}
fn next_prime(mut n: u64) -> u64 {
    n |= 1;
    while !is_prime(n) {
        n += 2;
    }
    n
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else if n < 256 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, n as u8]
    }
}
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(body.len()));
    v.extend_from_slice(body);
    v
}
fn der_uint(n: u128) -> Vec<u8> {
    let mut b: Vec<u8> = n
        .to_be_bytes()
        .into_iter()
        .skip_while(|&x| x == 0)
        .collect();
    if b.first().is_some_and(|x| x & 0x80 != 0) {
        b.insert(0, 0);
    }
    der(0x02, &b)
}

fn base64_encode(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

/// An RSA public key (PEM) whose two primes are close together, so a Fermat attack breaks it.
pub fn weak_rsa_pem() -> String {
    let p = next_prime((1u64 << 62) + 12345);
    let q = next_prime(p + 2000);
    let n = u128::from(p) * u128::from(q);
    let rsa_key = der(0x30, &[der_uint(n), der_uint(65537)].concat());
    let mut bits = vec![0u8];
    bits.extend(rsa_key);
    let alg = der(
        0x30,
        &[
            der(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            ),
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    let spki = der(0x30, &[alg, der(0x03, &bits)].concat());
    let b64 = base64_encode(&spki);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem += std::str::from_utf8(line).expect("ascii");
        pem.push('\n');
    }
    pem + "-----END PUBLIC KEY-----\n"
}

fn pdf() -> Vec<u8> {
    let stream = b"BT /F1 14 Tf 20 80 Td (flag{pdf_text}) Tj ET";
    let objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_vec(),
        [format!("<< /Length {} >>\nstream\n", stream.len()).as_bytes(), stream, b"\nendstream"].concat(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ];
    let mut body = b"%PDF-1.4\n".to_vec();
    let mut offs = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offs.push(body.len());
        body.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        body.extend_from_slice(o);
        body.extend_from_slice(b"\nendobj\n");
    }
    let xref = body.len();
    body.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offs {
        body.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    body.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    body
}

pub fn make_all(dir: &Path) -> Result<()> {
    make(dir, !cfg!(windows))
}

/// `external` = also build the files that need outside programs (only inside the Kali image).
pub fn make(dir: &Path, external: bool) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let w = |name: &str, data: &[u8]| {
        std::fs::write(dir.join(name), data).with_context(|| name.to_string())
    };

    // pictures and archives built here
    let base = synth::synthetic_png(16, 16);
    w(
        "cat.png",
        &[&base[..], b"\nCTF{png_trailer_flag}\n"].concat(),
    )?;
    let layer2 = synth::stored_zip("layer2.txt", b"ZmxhZ3tsYXllcl90d29fZm91bmR9\n");
    w("layered.png", &[&base[..], &layer2[..]].concat())?;
    w(
        "archive.zip",
        &synth::stored_zip("hint.txt", b"the flag is in another castle\n"),
    )?;
    w("lsb.png", &synth::lsb_png(64, 64, b"flag{lsb_hidden}"))?;
    let mut strip = synth::synthetic_png(20, 40);
    synth::lower_png_height(&mut strip, 5);
    w("strip.png", &strip)?;

    // data files
    let text = b"The quick brown fox jumps over the lazy dog while the committee reviews the quarterly report. Security is a process, not a product, and every analyst knows that a good habit beats a good tool. ".repeat(6);
    let key = b"k3y";
    w(
        "xor.bin",
        &text
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % 3])
            .collect::<Vec<u8>>(),
    )?;
    w("rsa_pub.pem", weak_rsa_pem().as_bytes())?;
    w("doc.pdf", &pdf())?;
    w("capture.pcap", &capture_http_dns())?;
    w("capture2.pcap", &capture_exfil())?;
    w(
        "tone.wav",
        &synth::wav_bytes(8000, &synth::tone(8000, &[440.0], 1000)),
    )?;
    w("dtmf.wav", &synth::dtmf_wav(8000, "31337"))?;
    w("morse.wav", &synth::morse_wav(8000, "... --- ..."))?;
    let mut utf16 = [0u8, 1, 2].repeat(8);
    utf16.extend("flag{utf16_text}".encode_utf16().flat_map(u16::to_le_bytes));
    utf16.extend([0u8, 1].repeat(8));
    w("utf16.bin", &utf16)?;
    w(
        "email.bin",
        &b"\x00\x01junk\x02 contact: analyst@example.com and http://files.example.com/x \x03\x04"
            .repeat(4),
    )?;
    let zw: String = "flag{zero_width}"
        .bytes()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
        .map(|x| if x == 1 { '\u{200c}' } else { '\u{200b}' })
        .collect();
    w(
        "zw.txt",
        format!("Meeting moved to Friday.{zw} Thanks.\n").as_bytes(),
    )?;
    w("secret.txt", b"flag{steg_hidden}\n")?;
    w(
        "firmware.hex",
        ihex_text(b"\x0c\x94\x5c\x00 flag{from_firmware} \x00\x00").as_bytes(),
    )?;
    w("binary.txt", bits_text(b"flag{binary_digits}").as_bytes())?;
    w("caesar.txt", caesar_text().as_bytes())?;

    // made with outside programs
    if !external {
        println!("skipped the files that need outside programs");
        return list(dir);
    }
    optional(
        "fs.img",
        "sh",
        &[
            "-c",
            "mkdir -p fsroot && printf 'flag{recovered_file}\\n' > fsroot/note.txt && mke2fs -q -t ext2 -d fsroot fs.img 1M && rm -rf fsroot",
        ],
        dir,
    );
    optional(
        "layers.tar.xz",
        "sh",
        &[
            "-c",
            "mkdir -p t && printf 'flag{in_the_tar}\\n' > t/inner.txt && tar -cJf layers.tar.xz t && rm -rf t",
        ],
        dir,
    );
    optional(
        "prog",
        "sh",
        &[
            "-c",
            "printf '#include <stdio.h>\\n#include <string.h>\\nint check(const char *s){return strcmp(s,\"s3cr3t_pw\")==0;}\\nint main(int c,char**v){if(c>1&&check(v[1])){puts(\"flag{reversing_ok}\");return 0;}puts(\"nope\");return 1;}\\n' > prog.c && gcc -O0 -o prog prog.c && rm prog.c",
        ],
        dir,
    );
    optional(
        "prog_rt",
        "sh",
        &[
            "-c",
            "printf '#include <stdio.h>\\nstatic const unsigned char enc[]={0x47,0x4d,0x40,0x46,0x5a,0x43,0x54,0x48,0x4d,0x55,0x7e,0x40,0x55,0x7e,0x53,0x54,0x4f,0x55,0x48,0x4c,0x44,0x5c,0x00};\\nchar out[64];\\nint main(void){int i=0;for(;enc[i];i++)out[i]=enc[i]^0x21;out[i]=0;puts(\"nothing to see\");return 0;}\\n' > prog_rt.c && gcc -O0 -o prog_rt prog_rt.c && rm prog_rt.c",
        ],
        dir,
    );
    optional(
        "prog_chk",
        "sh",
        &[
            "-c",
            "printf '#include <stdio.h>\\nstatic const unsigned char t[]={0x59,0x53,0x47,0x75,0x4f,0x52,0x4f,0x49,0x75,0x45,0x41,0x00};\\nint main(void){char s[64];int i;if(scanf(\"%%63s\",s)!=1)return 1;for(i=0;t[i];i++){if((unsigned char)(s[i]^0x2a)!=t[i]){puts(\"Wrong!\");return 1;}}if(s[i]!=0){puts(\"Wrong!\");return 1;}puts(\"Correct! flag{symbolic_wins}\");return 0;}\\n' > prog_chk.c && gcc -O0 -o prog_chk prog_chk.c && rm prog_chk.c",
        ],
        dir,
    );
    optional(
        "prog_packed",
        "upx",
        &["-q", "-o", "prog_packed", "prog"],
        dir,
    );
    optional(
        "pyi_prog",
        "sh",
        &[
            "-c",
            "printf 'print(\"flag{inside_pyinstaller}\")\\n' > pyi_src.py && pyinstaller --onefile --name pyi_prog --distpath . --workpath pyi_build --specpath pyi_build pyi_src.py > /dev/null 2>&1; rm -rf pyi_build pyi_src.py",
        ],
        dir,
    );
    optional(
        "base.jpg",
        "convert",
        &[
            "-size",
            "400x400",
            "plasma:fractal",
            "-quality",
            "92",
            "base.jpg",
        ],
        dir,
    );
    optional(
        "stego.jpg",
        "steghide",
        &[
            "embed",
            "-cf",
            "base.jpg",
            "-ef",
            "secret.txt",
            "-p",
            "",
            "-sf",
            "stego.jpg",
            "-f",
        ],
        dir,
    );
    optional(
        "outguess.jpg",
        "outguess",
        &["-d", "secret.txt", "base.jpg", "outguess.jpg"],
        dir,
    );
    optional(
        "exif.jpg",
        "sh",
        &[
            "-c",
            "cp base.jpg exif.jpg && exiftool -overwrite_original -Comment=flag{exif_comment} -Artist=nobody exif.jpg",
        ],
        dir,
    );
    optional(
        "qr.png",
        "qrencode",
        &["-o", "qr.png", "-s", "8", "flag{qr_ok}"],
        dir,
    );
    optional(
        "text.png",
        "convert",
        &[
            "-size",
            "520x120",
            "xc:white",
            "-font",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "-pointsize",
            "52",
            "-fill",
            "black",
            "-annotate",
            "+12+80",
            "FLAG QR OK",
            "text.png",
        ],
        dir,
    );
    optional(
        "notes.db",
        "sh",
        &[
            "-c",
            "rm -f notes.db && sqlite3 notes.db \"create table notes(id integer, body text); insert into notes values (1,'flag{sqlite_ok}');\"",
        ],
        dir,
    );
    optional(
        "cert.pem",
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "/dev/null",
            "-subj",
            "/CN=flag{cert_cn}",
            "-days",
            "30",
            "-out",
            "cert.pem",
        ],
        dir,
    );
    optional(
        "msg.gpg",
        "gpg",
        &[
            "--batch",
            "--yes",
            "--passphrase",
            "hunter2",
            "--pinentry-mode",
            "loopback",
            "-c",
            "-o",
            "msg.gpg",
            "secret.txt",
        ],
        dir,
    );
    optional(
        "song.mp3",
        "ffmpeg",
        &[
            "-nostdin",
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=2",
            "-metadata",
            "comment=listen: https://youtu.be/dQw4w9WgXcQ",
            "-q:a",
            "9",
            "song.mp3",
        ],
        dir,
    );
    optional(
        "video.mp4",
        "ffmpeg",
        &[
            "-nostdin",
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=2:size=160x120:rate=5",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=330:duration=2",
            "-shortest",
            "-pix_fmt",
            "yuv420p",
            "video.mp4",
        ],
        dir,
    );
    optional(
        "snow.txt",
        "sh",
        &[
            "-c",
            "printf 'a plain looking cover text\\nwith two lines of it\\n' > cover.txt && stegsnow -C -m 'flag{snow_ok}' cover.txt snow.txt && rm cover.txt",
        ],
        dir,
    );

    // a disk image with one deleted file
    optional(
        "disk.img",
        "sh",
        &[
            "-c",
            "truncate -s 16M disk.img && printf 'label: dos\\nstart=2048, type=e\\n' | sfdisk -q disk.img && mkfs.vfat -F 16 --offset 2048 disk.img >/dev/null && printf 'this file stays\\n' > kept.txt && printf 'flag{deleted_file}\\n' > gone.txt && mcopy -i disk.img@@1048576 kept.txt ::kept.txt && mcopy -i disk.img@@1048576 gone.txt ::gone.txt && mdel -i disk.img@@1048576 ::gone.txt && rm kept.txt gone.txt",
        ],
        dir,
    );

    list(dir)
}

fn list(dir: &Path) -> Result<()> {
    let mut names: Vec<String> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    println!("fixtures: {}", names.join(" "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_weak_key_is_a_well_formed_public_key_with_close_primes() {
        let pem = weak_rsa_pem();
        assert!(
            pem.starts_with("-----BEGIN PUBLIC KEY-----\n")
                && pem.ends_with("-----END PUBLIC KEY-----\n")
        );
        let p = next_prime((1u64 << 62) + 12345);
        let q = next_prime(p + 2000);
        assert!(is_prime(p) && is_prime(q) && q - p < 3000);
        assert!(!is_prime(p * 3) && !is_prime(1) && is_prime(2) && is_prime(1_000_000_007));
    }

    #[test]
    fn the_der_helpers_encode_known_values() {
        assert_eq!(der_uint(65537), vec![2, 3, 1, 0, 1]);
        assert_eq!(der_uint(128), vec![2, 2, 0, 128]);
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
    }

    #[test]
    fn captures_start_with_the_pcap_magic_and_are_recognised_by_triage() {
        for c in [capture_http_dns(), capture_exfil()] {
            assert_eq!(
                ctfa_student::triage::detect(&c),
                ctfa_student::triage::Kind::Pcap
            );
        }
    }

    #[test]
    fn making_the_pure_rust_fixtures_works_without_any_outside_program() {
        let d = tempfile::tempdir().unwrap();
        // outside programs are optional; the Rust-built files must exist regardless
        make(d.path(), false).unwrap();
        for f in [
            "cat.png",
            "layered.png",
            "archive.zip",
            "lsb.png",
            "strip.png",
            "xor.bin",
            "rsa_pub.pem",
            "doc.pdf",
            "capture.pcap",
            "capture2.pcap",
            "dtmf.wav",
            "morse.wav",
            "zw.txt",
            "utf16.bin",
        ] {
            assert!(d.path().join(f).is_file(), "{f}");
        }
    }
}
