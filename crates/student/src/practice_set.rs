//! The 50 practice problems. All are made up for this program and built on the spot, so nothing
//! here comes from a real competition. Every one can be solved in the practice terminal, and a
//! test replays each solution to prove it.

use crate::practice_lessons as lessons;
use crate::synth;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Every step is told: what to type, what to look for, and why.
    GetStarted,
    /// One lesson for each of the main tools.
    Tools,
    /// Published techniques, each with its source.
    Method,
    Easy,
    Medium,
    Hard,
}

pub struct Step {
    pub command: String,
    pub why: &'static str,
    /// What the student should notice in the output.
    pub observe: String,
}

/// What a command's output is worth looking at for, when a problem says nothing more exact.
fn usual(command: &str) -> String {
    let words: Vec<&str> = command.split_whitespace().collect();
    let saved = command.contains(" > ");
    let text = match words.first().copied().unwrap_or_default() {
        _ if saved => "a line saying how many bytes were saved; the next step reads that file",
        "ls" => "the names and sizes of your files",
        "identify" => "what kind of file it really is, whatever its name says",
        "cat" => "the file's contents: ordinary words, or something that needs decoding",
        "strings" | "strings16" => "a readable line, especially one that starts with learn{",
        "hex" => "bytes on the left, the same bytes as letters on the right",
        "from" | "decode" | "reverse" | "numbers" => "text that reads normally again",
        "caesar" => "the one line out of 25 that reads as English",
        "xor" => "a result shaped like learn{...}",
        "vigenere" | "rail" => "the message turned back into English",
        "unzip" => "the names of the files that came out",
        "png" => "the real size of the picture and any problem found",
        "lsb" => "a hidden message built from the pixels",
        "media" => "tags and boxes that a player would not show you",
        "tones" => "the keys or letters heard in the sound",
        _ => "what changed",
    };
    text.to_string()
}

pub struct Problem {
    pub level: Level,
    pub field: &'static str,
    pub title: &'static str,
    pub goal: &'static str,
    /// A lesson in plain words, shown before the first step. Empty if there is none.
    pub intro: &'static str,
    /// Where the technique was published. Empty if it is not from a paper.
    pub source: &'static str,
    pub files: Vec<(&'static str, Vec<u8>)>,
    /// The way of thinking about it, shown as the first hint.
    pub nudge: &'static str,
    /// The solution.
    pub steps: Vec<Step>,
    pub flag: String,
    /// What the solution prints. Usually the flag itself; sometimes the part the student
    /// puts into the flag.
    pub seen: String,
}

pub(crate) const CRYPTO: &str = "Crypto";
pub(crate) const REVERSE: &str = "Reverse";
pub(crate) const FORENSICS: &str = "Forensics";
pub(crate) const HIDDEN: &str = "Hidden data";

pub(crate) const STORY: &str = "The old lighthouse keeper climbed the spiral staircase every evening to light the great lamp, \
and the ships that passed in the dark trusted that small flame to guide them safely past the rocks. \
Nobody in the village ever thanked him, but when the storms came they all slept soundly knowing the light was burning. ";

// ------------------------------------------------------------------ ways to hide things

pub(crate) fn b64(data: &[u8]) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for c in data.chunks(3) {
        let n = c.iter().fold(0u32, |a, b| (a << 8) | *b as u32) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(if i <= c.len() {
                A[(n >> (18 - 6 * i)) as usize & 63]
            } else {
                b'='
            });
        }
    }
    out
}

fn b32(data: &[u8]) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut acc, mut bits, mut out) = (0u64, 0, Vec::new());
    for b in data {
        acc = ((acc << 8) | *b as u64) & 0xffff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[(acc >> bits) as usize & 31]);
        }
    }
    if bits > 0 {
        out.push(A[(acc << (5 - bits)) as usize & 31]);
    }
    while !out.len().is_multiple_of(8) {
        out.push(b'=');
    }
    out
}

pub(crate) fn hex(data: &[u8]) -> Vec<u8> {
    data.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .into_bytes()
}

fn binary(data: &[u8]) -> Vec<u8> {
    data.iter()
        .map(|b| format!("{b:08b}"))
        .collect::<Vec<_>>()
        .join(" ")
        .into_bytes()
}

fn url(data: &[u8]) -> Vec<u8> {
    data.iter()
        .map(|b| format!("%{b:02X}"))
        .collect::<String>()
        .into_bytes()
}

fn rot13(s: &str) -> Vec<u8> {
    crate::decode::rot(s, 13).into_bytes()
}

pub(crate) fn xor(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter()
        .zip(key.iter().cycle())
        .map(|(a, b)| a ^ b)
        .collect()
}

pub(crate) fn vigenere(plain: &str, key: &str) -> Vec<u8> {
    let k = key.as_bytes();
    let mut i = 0;
    plain
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                let base = if c.is_ascii_lowercase() { b'a' } else { b'A' };
                let shift = k[i % k.len()] - b'a';
                i += 1;
                (((c as u8 - base) + shift) % 26 + base) as char
            } else {
                c
            }
        })
        .collect::<String>()
        .into_bytes()
}

fn rail(plain: &str, rails: usize) -> Vec<u8> {
    let cycle = 2 * (rails - 1);
    let mut rows = vec![String::new(); rails];
    for (i, c) in plain.chars().enumerate() {
        rows[(i % cycle).min(cycle - i % cycle)].push(c);
    }
    rows.concat().into_bytes()
}

pub(crate) fn backwards(mut data: Vec<u8>) -> Vec<u8> {
    data.reverse();
    data
}

/// Bytes that are not text, so only the planted text is readable.
pub(crate) fn noise(seed: u32, n: usize) -> Vec<u8> {
    (0..n as u32)
        .map(|i| (i.wrapping_add(seed).wrapping_mul(2654435761) >> 13) as u8 | 0x80)
        .collect()
}

fn blob(before: &[u8], planted: &[u8]) -> Vec<u8> {
    let mut b = before.to_vec();
    b.extend(noise(7, 200));
    b.push(0);
    b.extend_from_slice(planted);
    b.push(0);
    b.extend(noise(99, 160));
    b
}

/// A stand-in for a compiled program: it has the header of one and never runs.
fn program(planted: &[u8]) -> Vec<u8> {
    blob(
        b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0\x01\0\0\0",
        planted,
    )
}

fn wide(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}

pub(crate) fn png_with(after: &[u8]) -> Vec<u8> {
    let mut p = synth::synthetic_png(24, 24);
    p.extend_from_slice(after);
    p
}

fn png_text(value: &[u8]) -> Vec<u8> {
    let mut data = b"Comment\0".to_vec();
    data.extend_from_slice(value);
    let p = synth::synthetic_png(24, 24);
    // The text chunk goes just before the closing chunk, which is 12 bytes long.
    let cut = p.len() - 12;
    let mut out = p[..cut].to_vec();
    out.extend(synth::png_chunk(b"tEXt", &data));
    out.extend_from_slice(&p[cut..]);
    out
}

pub(crate) fn zip(name: &str, data: &[u8]) -> Vec<u8> {
    synth::stored_zip(name, data)
}

fn zero_width(cover: &str, secret: &str) -> Vec<u8> {
    let hidden: String = secret
        .bytes()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
        .map(|x| if x == 1 { '\u{200c}' } else { '\u{200b}' })
        .collect();
    format!("{cover}{hidden}\n").into_bytes()
}

fn spaces(secret: &str) -> Vec<u8> {
    secret
        .bytes()
        .map(|b| format!("{b:08b}"))
        .collect::<String>()
        .chars()
        .map(|c| if c == '0' { ' ' } else { '\u{2003}' })
        .collect::<String>()
        .into_bytes()
}

fn list(data: &[u8]) -> String {
    data.iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn source(comment: &str, array: &[u8], check: &str) -> Vec<u8> {
    format!(
        "// {comment}\nint check(const char *input) {{\n  unsigned char secret[] = {{{}}};\n  {check}\n}}\n",
        list(array)
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn p(
    level: Level,
    field: &'static str,
    title: &'static str,
    goal: &'static str,
    files: Vec<(&'static str, Vec<u8>)>,
    nudge: &'static str,
    steps: &[(&str, &'static str)],
    flag: &str,
) -> Problem {
    Problem {
        level,
        field,
        title,
        goal,
        intro: "",
        source: "",
        files,
        nudge,
        steps: steps
            .iter()
            .map(|(command, why)| Step {
                command: command.to_string(),
                why,
                observe: usual(command),
            })
            .collect(),
        flag: flag.to_string(),
        seen: flag.to_string(),
    }
}

/// For answers the student puts together from what a command shows.
pub(crate) fn seen(mut problem: Problem, what: &str) -> Problem {
    problem.seen = what.to_string();
    problem
}

#[rustfmt::skip]
fn easy() -> Vec<Problem> {
    use Level::Easy as E;
    vec![
        p(E, FORENSICS, "Words in the noise", "The file looks like nonsense. A flag is somewhere inside.",
          vec![("noise.bin", blob(b"", b"learn{strings_find_text}"))], "Readable text survives inside binary files.",
          &[("identify noise.bin", "Always ask what a file is first."), ("strings noise.bin", "It prints every run of readable characters.")],
          "learn{strings_find_text}"),
        p(E, FORENSICS, "After the last page", "The picture opens fine, but something was added to it.",
          vec![("photo.png", png_with(b"\nps: learn{after_the_end}\n"))], "A picture format says where it ends.",
          &[("identify photo.png", "Check what it is and whether anything looks odd."), ("strings photo.png", "The extra data is plain text.")],
          "learn{after_the_end}"),
        p(E, FORENSICS, "Wide letters", "A Windows program stored its text two bytes per letter.",
          vec![("dump.bin", blob(b"", &wide("learn{two_bytes_a_letter}")))], "Ordinary text search skips 16-bit text.",
          &[("strings dump.bin", "Note that nothing useful appears."), ("strings16 dump.bin", "This reads letters stored with a zero byte after each.")],
          "learn{two_bytes_a_letter}"),
        p(E, FORENSICS, "The wrong name", "This 'text file' does not behave like one.",
          vec![("notes.txt", zip("inside.txt", b"learn{names_can_lie}\n"))], "Trust the first bytes, not the file name.",
          &[("identify notes.txt", "It is really a ZIP archive."), ("unzip notes.txt", "Take the file out."), ("cat inside.txt", "Read it.")],
          "learn{names_can_lie}"),
        p(E, FORENSICS, "Boxed up", "Open the archive.",
          vec![("box.zip", zip("letter.txt", b"Dear player, learn{open_the_box}\n"))], "Archives are containers.",
          &[("unzip box.zip", "Extract what is inside."), ("cat letter.txt", "Read the extracted file.")],
          "learn{open_the_box}"),
        p(E, FORENSICS, "Look at the bytes", "Find the flag in the raw bytes.",
          vec![("tiny.bin", blob(b"\x01\x02\x03", b"learn{read_the_hex}"))], "A hex view shows bytes and their letters side by side.",
          &[("strings tiny.bin", "Readable runs are the quick way; 'hex tiny.bin' shows the same bytes in full.")],
          "learn{read_the_hex}"),
        p(E, CRYPTO, "Sixty-four", "Someone 'protected' a message.",
          vec![("message.txt", b64(b"learn{base64_is_not_encryption}"))], "Letters, digits and often = at the end.",
          &[("from base64 message.txt", "Base64 is an encoding: anyone can undo it.")], "learn{base64_is_not_encryption}"),
        p(E, CRYPTO, "Zero to F", "Only digits and the letters a to f.",
          vec![("message.txt", hex(b"learn{hex_is_just_bytes}"))], "Two characters make one byte.",
          &[("from hex message.txt", "Each pair of characters is one byte.")], "learn{hex_is_just_bytes}"),
        p(E, CRYPTO, "Ones and zeros", "The computer's own language.",
          vec![("message.txt", binary(b"learn{ones_and_zeros}"))], "Eight bits make one letter.",
          &[("from binary message.txt", "Read the bits eight at a time.")], "learn{ones_and_zeros}"),
        p(E, CRYPTO, "Half the alphabet", "Every letter moved by the same, famous amount.",
          vec![("message.txt", rot13("learn{thirteen_places}"))], "Shift by 13 and shift back by 13.",
          &[("from rot13 message.txt", "ROT13 undoes itself.")], "learn{thirteen_places}"),
        p(E, CRYPTO, "Mirror alphabet", "A became Z, B became Y.",
          vec![("message.txt", crate::decode::atbash("learn{mirror_letters}").into_bytes())], "The alphabet written backwards.",
          &[("from atbash message.txt", "Atbash swaps each letter with its mirror.")], "learn{mirror_letters}"),
        p(E, CRYPTO, "Thirty-two", "Only capital letters and digits 2 to 7.",
          vec![("message.txt", b32(b"learn{base32_shouts}"))], "A cousin of Base64.",
          &[("from base32 message.txt", "Base32 uses 32 symbols.")], "learn{base32_shouts}"),
        p(E, CRYPTO, "Percent signs", "It looks like part of a web address.",
          vec![("link.txt", url(b"learn{web_addresses}"))], "%41 is the letter A.",
          &[("from url link.txt", "Each % is followed by a byte in hex.")], "learn{web_addresses}"),
        p(E, HIDDEN, "The song's note", "The music file carries a note.",
          vec![("song.mp3", synth::mp3(&[("TIT2", "Practice Song"), ("COMM", "learn{comments_in_music}")], b""))],
          "Music files have tags that players rarely show.",
          &[("media song.mp3", "The metadata explorer lists every tag.")], "learn{comments_in_music}"),
        p(E, HIDDEN, "The clip's secret", "A video file with more than a video.",
          vec![("clip.mp4", synth::mp4("holiday", "learn{skipped_by_players}"))], "Players skip boxes they do not need.",
          &[("media clip.mp4", "It shows the boxes a player ignores.")], "learn{skipped_by_players}"),
        p(E, HIDDEN, "Picture caption", "The picture has a caption you cannot see.",
          vec![("art.png", png_text(b"learn{caption_inside}"))], "PNG files can carry text blocks.",
          &[("strings art.png", "The caption is stored as plain text.")], "learn{caption_inside}"),
        p(E, HIDDEN, "Backwards talk", "The message makes sense if you look at it the other way.",
          vec![("message.txt", backwards(b"learn{read_me_backwards}".to_vec()))], "Look at the last character first.",
          &[("cat message.txt", "See the closing bracket at the start."), ("reverse message.txt", "Turn it around.")], "learn{read_me_backwards}"),
        p(E, REVERSE, "The hard-coded password", "This program knows its own secret.",
          vec![("app.bin", program(b"Password:\0learn{hardcoded_secret}\0Access granted"))], "Programs keep their text inside them.",
          &[("identify app.bin", "It is a program."), ("strings app.bin", "Look next to the prompts it prints.")], "learn{hardcoded_secret}"),
        p(E, REVERSE, "Letters as numbers", "The password is written as numbers. Find the flag.",
          vec![("check.c", source("The secret is compared with what you type.", b"learn{ascii_codes}", "return strcmp(input, secret) == 0;"))],
          "Every letter has a number: A is 65.",
          &[("cat check.c", "Find what the input is compared with."), ("numbers check.c", "Turn the numbers back into letters.")], "learn{ascii_codes}"),
        p(E, REVERSE, "Encoded in the program", "The program hides its secret, not very well.",
          vec![("app.bin", program(&[b"Key: \0".to_vec(), b64(b"learn{encoded_in_program}")].concat()))],
          "Find the odd-looking string, then decode it.",
          &[("strings app.bin", "One line looks like Base64."), ("echo bGVhcm57ZW5jb2RlZF9pbl9wcm9ncmFtfQ== > word.txt", "Copy that line into its own file."), ("from base64 word.txt", "Decode it.")],
          "learn{encoded_in_program}"),
    ]
}

#[rustfmt::skip]
fn medium() -> Vec<Problem> {
    use Level::Medium as M;
    vec![
        p(M, CRYPTO, "The unknown shift", "A Caesar cipher, but by how much?",
          vec![("message.txt", crate::classic::shift_text("the password is learn{any_shift_at_all} keep it safe", 7).into_bytes())],
          "There are only 25 shifts. Try them all.", &[("caesar message.txt", "Read down the list for English.")], "learn{any_shift_at_all}"),
        p(M, CRYPTO, "Two coats", "Wrapped twice.",
          vec![("message.txt", hex(&b64(b"learn{peel_both_layers}")))], "Decode, look at what you got, decode again.",
          &[("from hex message.txt > step.txt", "The outer layer is hex."), ("from base64 step.txt", "What came out is Base64.")], "learn{peel_both_layers}"),
        p(M, CRYPTO, "One secret byte", "Every byte was XORed with the same byte.",
          vec![("secret.bin", xor(b"the flag is learn{one_byte_key} and nothing else", b"\x2f"))],
          "There are only 256 keys.", &[("xor secret.bin", "Without a key it tries all of them and shows the most readable.")], "learn{one_byte_key}"),
        p(M, CRYPTO, "The keyword", "A Vigenere cipher. The keeper wrote the word down somewhere.",
          vec![("message.txt", vigenere(&format!("{STORY}The word to remember is learn{{keyed_shifts}} tonight."), "lantern")), ("memo.txt", b"Do not forget: the key is lantern\n".to_vec())],
          "Look at every file you were given.", &[("cat memo.txt", "The key is written here."), ("vigenere message.txt lantern", "Undo the cipher with the key.")], "learn{keyed_shifts}"),
        p(M, CRYPTO, "Up and down the fence", "The letters are all there, in another order.",
          vec![("message.txt", rail("learn{zig_zag_reading}", 3))], "The letters of 'learn' are spread out in a pattern.",
          &[("rail message.txt 2", "Try two rails: not readable."), ("rail message.txt 3", "Three rails puts them back.")], "learn{zig_zag_reading}"),
        p(M, CRYPTO, "Numbers in a letter", "A list of numbers arrived by mail.",
          vec![("letter.txt", format!("Dear friend, here it is: {}\nBye.\n", list(&xor(b"learn{ascii_then_xor}", b"\x11"))).into_bytes())],
          "Turn the numbers into bytes first; they are still scrambled by one byte.",
          &[("numbers letter.txt > raw.bin", "Save the bytes."), ("xor raw.bin", "Try every one-byte key.")], "learn{ascii_then_xor}"),
        p(M, HIDDEN, "Invisible ink", "The note is longer than it looks.",
          vec![("note.txt", zero_width("The meeting moved to Friday.", "learn{invisible_ink}"))], "Some characters have no width at all.",
          &[("hex note.txt", "See the repeating bytes after the sentence."), ("from zerowidth note.txt", "Read the invisible characters as bits.")], "learn{invisible_ink}"),
        p(M, HIDDEN, "The blank page", "An empty file that is not empty.",
          vec![("page.txt", spaces("learn{blank_page}"))], "Two kinds of space can mean 0 and 1.",
          &[("hex page.txt", "Two different spaces."), ("from spaces page.txt", "Read them as bits.")], "learn{blank_page}"),
        seen(p(M, HIDDEN, "Cropped", "Part of the picture is missing. The flag is learn{H}, where H is the real height.",
          vec![("cropped.png", { let mut v = synth::synthetic_png(20, 40); synth::lower_png_height(&mut v, 5); v })], "The header can lie about the size.",
          &[("png cropped.png", "It finds the real height and repairs the file.")], "learn{40}"), "20 x 40"),
        p(M, HIDDEN, "Under the colours", "The secret is in the picture itself.",
          vec![("pixels.png", synth::lsb_png(32, 32, b"learn{lowest_bits}"))], "Changing the lowest bit of a colour is invisible.",
          &[("lsb pixels.png", "It collects the lowest bit of each pixel.")], "learn{lowest_bits}"),
        p(M, HIDDEN, "The artist's signature", "The song's tags hold something odd.",
          vec![("tune.mp3", synth::mp3(&[("TIT2", "Evening"), ("TPE1", "bGVhcm57dGFnZ2VkX2luX2Jhc2U2NH0=")], b""))],
          "Read every tag, not just the title.", &[("media tune.mp3", "The explorer also decodes Base64 values.")], "learn{tagged_in_base64}"),
        seen(p(M, HIDDEN, "Listen closely", "Someone is dialling. The flag is learn{the number}.",
          vec![("call.wav", synth::dtmf_wav(8000, "90210"))], "Each phone key makes two tones.",
          &[("tones call.wav", "It names the keys from their tones.")], "learn{90210}"), "90210"),
        seen(p(M, HIDDEN, "Short and long", "Beeps in the night. The flag is learn{WORD} in capitals.",
          vec![("beeps.wav", synth::morse_wav(8000, "... .. --. -. .- .-.."))], "Short and long beeps are an old alphabet.",
          &[("tones beeps.wav", "It reads the Morse code.")], "learn{SIGNAL}"), "SIGNAL"),
        p(M, FORENSICS, "Russian dolls", "An archive in an archive in an archive.",
          vec![("doll.zip", zip("middle.zip", &zip("small.zip", &zip("tiny.txt", b"learn{dolls_in_dolls}\n"))))],
          "Keep unpacking.", &[("unzip doll.zip", "First layer."), ("unzip middle.zip", "Second."), ("unzip small.zip", "Third."), ("cat tiny.txt", "The centre.")], "learn{dolls_in_dolls}"),
        p(M, FORENSICS, "Stowaway", "A picture is carrying luggage.",
          vec![("ship.png", png_with(&zip("cargo.txt", &b64(b"learn{zip_on_a_picture}"))))], "A ZIP can be glued to the end of a picture.",
          &[("identify ship.png", "Is there anything after the end?"), ("unzip ship.png", "Extract the glued archive."), ("from base64 cargo.txt", "The cargo is encoded.")], "learn{zip_on_a_picture}"),
        p(M, FORENSICS, "Printed out", "Someone printed a file as hex digits.",
          vec![("print.txt", hex(&zip("core.txt", b"learn{rebuild_the_file}\n")))], "Turn the digits back into the file, then ask what it is.",
          &[("from hex print.txt > file.bin", "Rebuild the file."), ("unzip file.bin", "It was an archive (PK)."), ("cat core.txt", "Read it.")], "learn{rebuild_the_file}"),
        p(M, FORENSICS, "Mirror file", "This file will not open. Look at its end.",
          vec![("broken.dat", backwards(zip("flip.txt", b"learn{flip_the_whole_file}\n")))], "The magic bytes are at the wrong end.",
          &[("hex broken.dat", "PK appears backwards at the end."), ("reverse broken.dat > fixed.zip", "Turn the whole file around."), ("unzip fixed.zip", "Now it opens."), ("cat flip.txt", "Read it.")], "learn{flip_the_whole_file}"),
        p(M, REVERSE, "The masked secret", "The program XORs your input before comparing.",
          vec![("check.c", source("Each character is XORed with 0x2a before the comparison.", &xor(b"learn{undo_the_mask}", b"\x2a"), "for (int i = 0; input[i]; i++) if ((input[i] ^ 0x2a) != secret[i]) return 0;\n  return 1;"))],
          "XOR with the same value undoes it.", &[("cat check.c", "See the mask."), ("numbers check.c > masked.bin", "Get the stored bytes."), ("xor masked.bin 0x2a", "Apply the mask again.")], "learn{undo_the_mask}"),
        p(M, REVERSE, "Spelled backwards", "The program's secret is there, in a way.",
          vec![("app.bin", program(&backwards(b"learn{stored_backwards}".to_vec())))], "Read the strings carefully.",
          &[("strings app.bin > words.txt", "Save the text."), ("reverse words.txt", "Turn it around.")], "learn{stored_backwards}"),
        p(M, REVERSE, "Shifted secret", "The source shifts your input before comparing.",
          vec![("check.c", b"// your input is shifted by 3 letters, then compared\nint check(char *s) { return strcmp(shift(s, 3), \"ohduq{vkliw_lqsxw}\") == 0; }\n".to_vec())],
          "Shift the stored text back.", &[("caesar check.c", "Find the line that reads learn{ .")], "learn{shift_input}"),
    ]
}

#[rustfmt::skip]
fn hard() -> Vec<Problem> {
    use Level::Hard as H;
    let boxed = String::from_utf8(hex(&rot13("learn{box_hex_rot}"))).unwrap_or_default();
    let mut video = p(H, HIDDEN, "Box within a box", "The video says nothing.",
        vec![("scene.mp4", synth::mp4("scene one", &boxed))], "Three steps.",
        &[("media scene.mp4", "Find the skipped box.")], "learn{box_hex_rot}");
    video.steps.extend(
        [
            (format!("echo {boxed} > a.txt"), "Copy the digits into a file."),
            ("from hex a.txt > b.txt".to_string(), "Hex."),
            ("from rot13 b.txt".to_string(), "ROT13."),
        ]
        .map(|(command, why)| Step {
            observe: usual(&command),
            command,
            why,
        }),
    );
    vec![
        p(H, HIDDEN, "Pixels, then letters", "Nothing to see here.",
          vec![("still.png", synth::lsb_png(40, 40, &b64(b"learn{two_places_to_look}")))], "Hidden, then encoded.",
          &[("lsb still.png > found.txt", "Lowest bits."), ("from base64 found.txt", "Then decode.")], "learn{two_places_to_look}"),
        p(H, HIDDEN, "The band's password", "Two songs and a locked file.",
          vec![("single.mp3", synth::mp3(&[("TIT2", "Night"), ("COMM", "the key is the other song's artist")], b"")), ("locked.bin", xor(b"learn{the_tag_is_the_key}", b"nightowl")), ("cover.mp3", synth::mp3(&[("TPE1", "nightowl")], b""))],
          "A tag can be a key.", &[("media single.mp3", "It says where to look."), ("media cover.mp3", "The artist name."), ("xor locked.bin nightowl", "Use it as the key.")], "learn{the_tag_is_the_key}"),
        video,
        p(H, CRYPTO, "Three coats", "Wrapped, wrapped and wrapped.",
          vec![("parcel.txt", b64(&hex(&rot13("learn{patience_pays}"))))], "Name each layer before peeling it.",
          &[("from base64 parcel.txt > a.txt", "Base64."), ("from hex a.txt > b.txt", "Hex."), ("from rot13 b.txt", "ROT13.")], "learn{patience_pays}"),
        p(H, CRYPTO, "Fence and coat", "The order is wrong and so are the letters.",
          vec![("message.txt", b64(&rail("learn{two_old_tricks}", 4)))], "An encoding outside, a transposition inside.",
          &[("from base64 message.txt > a.txt", "Outer layer."), ("rail a.txt 4", "Then the rail fence.")], "learn{two_old_tricks}"),
        p(H, CRYPTO, "The dialled key", "The key was phoned in.",
          vec![("key.wav", synth::dtmf_wav(8000, "4071")), ("cipher.bin", xor(b"learn{keys_can_be_heard}", b"4071"))], "Listen, then unlock.",
          &[("tones key.wav", "Hear the digits."), ("xor cipher.bin 4071", "Use them as the key.")], "learn{keys_can_be_heard}"),
        p(H, FORENSICS, "Turned inside out", "A picture with a passenger that faces the wrong way.",
          vec![("holiday.png", png_with(&backwards(zip("p.txt", &rot13("learn{reverse_the_passenger}")))))], "Look at the extra part the other way round.",
          &[("reverse holiday.png > r.bin", "Reversing the whole file puts the archive the right way round."), ("unzip r.bin", "Extract it."), ("from rot13 p.txt", "One last layer.")], "learn{reverse_the_passenger}"),
        p(H, FORENSICS, "Paper trail", "Two archives and a note.",
          vec![("evidence.zip", zip("inner.zip", &zip("note.txt", &zero_width("Nothing to report.", "learn{clean_looking_note}"))))], "The last file looks innocent.",
          &[("unzip evidence.zip", "Open."), ("unzip inner.zip", "Open again."), ("from zerowidth note.txt", "Read what cannot be seen.")], "learn{clean_looking_note}"),
        p(H, REVERSE, "Rotating mask", "The program uses a word as its mask.",
          vec![("check.c", source("Each character is XORed with the next letter of the word \"orbit\".", &xor(b"learn{repeating_mask}", b"orbit"), "for (int i = 0; input[i]; i++) if ((input[i] ^ \"orbit\"[i % 5]) != secret[i]) return 0;\n  return 1;"))],
          "A repeating key XOR.", &[("cat check.c", "Find the word."), ("numbers check.c > m.bin", "Get the bytes."), ("xor m.bin orbit", "Undo it.")], "learn{repeating_mask}"),
        p(H, REVERSE, "Twice hidden", "The source stores an encoded secret, masked.",
          vec![("check.c", source("Your input is Base64-encoded, then each byte is XORed with 0x13.", &xor(&b64(b"learn{work_it_backwards}"), b"\x13"), "return same(mask(base64(input), 0x13), secret);"))],
          "Undo the steps in reverse order.", &[("numbers check.c > m.bin", "The stored bytes."), ("xor m.bin 0x13 > e.txt", "Undo the last step first."), ("from base64 e.txt", "Then the first.")], "learn{work_it_backwards}"),
    ]
}

/// A problem where each step also says what to look for.
fn told(
    field: &'static str,
    title: &'static str,
    goal: &'static str,
    files: Vec<(&'static str, Vec<u8>)>,
    steps: &[(&str, &'static str, &str)],
    flag: &str,
) -> Problem {
    Problem {
        level: Level::GetStarted,
        field,
        title,
        goal,
        intro: "",
        source: "",
        files,
        nudge: "Follow the step on screen: type it exactly, then read what comes back.",
        steps: steps
            .iter()
            .map(|(command, why, observe)| Step {
                command: command.to_string(),
                why,
                observe: observe.to_string(),
            })
            .collect(),
        flag: flag.to_string(),
        seen: flag.to_string(),
    }
}

#[rustfmt::skip]
fn get_started() -> Vec<Problem> {
    vec![
        told(FORENSICS, "Your first file", "Learn to see what you were given and read it.",
            vec![("welcome.txt", b"Welcome, player!\nA flag is the secret text you hand in to score.\nHere is yours: learn{my_first_flag}\n".to_vec())],
            &[("ls", "Before anything else, see which files you have.", "one file, welcome.txt, and how many bytes it holds"),
              ("cat welcome.txt", "cat prints a text file on the screen.", "the last line: the flag, shaped like learn{...}")],
            "learn{my_first_flag}"),
        told(FORENSICS, "Words inside noise", "Most files are not plain text. Find the words anyway.",
            vec![("thing.bin", blob(b"", b"learn{words_survive}"))],
            &[("identify thing.bin", "Ask what the file is, so you know which tools make sense.", "it says this is binary data, not text"),
              ("strings thing.bin", "strings keeps only the runs of readable characters.", "one line starts with learn{ among the rest")],
            "learn{words_survive}"),
        told(CRYPTO, "Your first decoding", "A message was written in Base64.",
            vec![("secret.txt", b64(b"learn{decoding_is_easy}"))],
            &[("cat secret.txt", "Look at the text before doing anything to it.", "only letters and digits, maybe = at the end: the look of Base64"),
              ("from base64 secret.txt", "Base64 is not a lock: anyone can turn it back.", "normal text appears, and it is the flag")],
            "learn{decoding_is_easy}"),
        told(CRYPTO, "Pairs of characters", "Every byte can be written as two characters.",
            vec![("digits.txt", hex(b"learn{two_digits_one_byte}"))],
            &[("cat digits.txt", "Look at which characters are used.", "only 0-9 and a-f: that is hexadecimal"),
              ("from hex digits.txt", "Each pair of hex digits is one letter.", "the pairs become letters")],
            "learn{two_digits_one_byte}"),
        told(CRYPTO, "Turn the wheel", "Each letter was moved along the alphabet.",
            vec![("wheel.txt", rot13("learn{turn_it_back}"))],
            &[("cat wheel.txt", "The shape word{...} is still there, only the letters changed.", "curly brackets in the right places with strange letters around them"),
              ("from rot13 wheel.txt", "ROT13 moves every letter by 13, so doing it again undoes it.", "the word learn is back")],
            "learn{turn_it_back}"),
        told(FORENSICS, "A box of files", "One file can hold others.",
            vec![("parcel.zip", zip("gift.txt", b"You unwrapped it: learn{inside_the_box}\n"))],
            &[("identify parcel.zip", "Confirm it is an archive before opening it.", "it says ZIP archive"),
              ("unzip parcel.zip", "Take out what is inside.", "a new file name: gift.txt"),
              ("cat gift.txt", "Read what came out.", "the flag at the end of the line")],
            "learn{inside_the_box}"),
        told(HIDDEN, "What the player hides", "A song carries more than sound.",
            vec![("demo.mp3", synth::mp3(&[("TIT2", "Demo"), ("COMM", "learn{read_the_tags}")], b""))],
            &[("media demo.mp3", "Music files have tags: title, artist, comments. Players show only some.", "the comment tag (COMM) holds the flag")],
            "learn{read_the_tags}"),
        told(HIDDEN, "After the picture ends", "Something was stuck to the end of a picture.",
            vec![("holiday.png", png_with(b"\nnote: learn{past_the_end}\n"))],
            &[("identify holiday.png", "Check the file is what it claims, and whether anything follows it.", "a PNG picture, with a note about extra data"),
              ("strings holiday.png", "The extra part is ordinary text.", "a line near the bottom starting with note:")],
            "learn{past_the_end}"),
        told(REVERSE, "Read the program", "A program checks a password. The password is inside it.",
            vec![("door.bin", program(b"Enter password:\0learn{the_door_key}\0Welcome"))],
            &[("identify door.bin", "Learn what you are dealing with before reading it.", "an ELF file: a Linux program"),
              ("strings door.bin", "Programs keep the text they print and compare inside themselves.", "the line right after 'Enter password:'")],
            "learn{the_door_key}"),
        told(REVERSE, "Numbers are letters", "The source code stores the password as numbers.",
            vec![("lock.c", source("The stored bytes are compared with your input.", b"learn{numbers_spell_it}", "return memcmp(input, secret, sizeof secret) == 0;"))],
            &[("cat lock.c", "Read the code and find what your input is compared with.", "a list of numbers called secret; 108 is the letter l"),
              ("numbers lock.c", "Turn that list back into characters.", "the numbers spell the flag")],
            "learn{numbers_spell_it}"),
    ]
}

/// Every problem. The number of a problem is its place here, and ticks are saved by number, so
/// new ones go at the end.
pub fn all() -> Vec<Problem> {
    let mut v = easy();
    v.extend(medium());
    v.extend(hard());
    let mut first = get_started();
    for problem in &mut first {
        if let Some((_, text)) = lessons::BASICS.iter().find(|b| b.0 == problem.title) {
            problem.intro = text;
        }
    }
    v.extend(first);
    v.extend(lessons::more_basics());
    v.extend(lessons::tools());
    v.extend(lessons::methods());
    v
}
