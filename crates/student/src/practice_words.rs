//! A small word list for beginners: `what WORD` in the practice terminal.

pub const WORDS: &[(&str, &str)] = &[
    (
        "flag",
        "The secret text that proves you solved a challenge. Here: learn{...}.",
    ),
    (
        "byte",
        "A number from 0 to 255. Every file is a long row of them.",
    ),
    ("bit", "A single 0 or 1. Eight bits make a byte."),
    (
        "file",
        "A named row of bytes: a note, a picture, a program.",
    ),
    (
        "magic",
        "The first bytes of a file, which say what kind it is. PNG starts 89 50 4E 47.",
    ),
    (
        "ascii",
        "The table that gives each character a number: A is 65, a is 97.",
    ),
    (
        "hex",
        "Counting with 16 symbols, 0-9 and a-f. Two symbols write one byte.",
    ),
    (
        "base64",
        "A way to write bytes with letters, digits, + and /. It hides nothing.",
    ),
    (
        "encoding",
        "Writing data another way. Anyone can reverse it, no key needed.",
    ),
    (
        "encryption",
        "Scrambling data with a secret key. Without the key it should stay unreadable.",
    ),
    (
        "cipher",
        "A method that scrambles a message, usually with a key.",
    ),
    ("key", "The secret value a cipher needs."),
    (
        "xor",
        "A bit operation: same bits give 0, different give 1. Doing it twice undoes it.",
    ),
    ("bruteforce", "Trying every possibility until one works."),
    (
        "metadata",
        "Information about a file kept inside it: author, comment, date.",
    ),
    ("archive", "One file that holds other files, such as a ZIP."),
    (
        "steganography",
        "Hiding a message inside something innocent, such as a picture.",
    ),
    (
        "lsb",
        "Least significant bit: the smallest bit of a byte. Changing it is invisible.",
    ),
    ("elf", "The format of a Linux program."),
    (
        "reversing",
        "Finding out how a program works without its source code.",
    ),
    (
        "assembly",
        "The processor's own instructions, written so people can read them.",
    ),
    (
        "decompile",
        "Turning a program back into code that looks like C.",
    ),
    (
        "symbol",
        "The name of a function or variable left inside a program.",
    ),
    ("pcap", "A saved recording of network traffic."),
    (
        "rsa",
        "A public-key cipher built on two large secret primes.",
    ),
    ("prime", "A number divisible only by 1 and itself."),
    (
        "entropy",
        "How unpredictable data is, from 0 to 8 bits per byte.",
    ),
    (
        "carving",
        "Cutting files out of raw data by their start and end signatures.",
    ),
];

pub fn explain(word: Option<&str>) -> String {
    let asked = word.map(str::to_ascii_lowercase);
    if let Some((w, text)) = WORDS.iter().find(|w| Some(w.0) == asked.as_deref()) {
        return format!("{w}: {text}");
    }
    let all: Vec<&str> = WORDS.iter().map(|w| w.0).collect();
    format!("Type: what WORD. I can explain: {}.", all.join(", "))
}
