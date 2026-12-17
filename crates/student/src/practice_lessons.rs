//! Lessons: the longer explanations for "Get started", and the "Tools practice" and "Methods"
//! problems. All made up for this program.

use crate::practice_methods::{inverse, power};
use crate::practice_set::{
    CRYPTO, FORENSICS, HIDDEN, Level, Problem, REVERSE, STORY, Step, b64, backwards, hex, noise,
    png_with, seen, vigenere, xor, zip,
};
use crate::synth;

/// The plain-language lesson shown before each of the first ten "Get started" problems.
pub const BASICS: &[(&str, &str)] = &[
    (
        "Your first file",
        "A computer keeps everything in files: notes, pictures, programs.\n\
         You work with them by typing short commands and pressing Enter.\n\
         'ls' means LIST: it shows the files you have. It changes nothing.\n\
         'cat FILE' prints what is inside a file, so you can read it.\n\
         A FLAG is the secret text that proves you solved a challenge. Here it\n\
         always looks like learn{words_like_this}. You hand it in with 'submit'.",
    ),
    (
        "Words inside noise",
        "A file is a long row of numbers called BYTES (each from 0 to 255).\n\
         Some bytes stand for letters. The others only make sense to a program.\n\
         Printed with 'cat', such a file looks like rubbish.\n\
         'strings' throws the rubbish away and keeps runs of real letters.\n\
         This is very often the first thing a player tries on an unknown file.",
    ),
    (
        "Your first decoding",
        "ENCODING means writing the same data with a different alphabet.\n\
         It hides nothing: whoever knows the alphabet can turn it back.\n\
         (ENCRYPTION is different: it needs a secret key.)\n\
         BASE64 uses A-Z, a-z, 0-9, + and /, and often ends with = signs.\n\
         When you see that shape, try 'from base64'.",
    ),
    (
        "Pairs of characters",
        "Programmers often write bytes in HEXADECIMAL, or 'hex' for short.\n\
         Hex counts with sixteen symbols: 0 1 2 3 4 5 6 7 8 9 a b c d e f.\n\
         Two hex symbols make exactly one byte. 41 is the letter A.\n\
         So a long line of only 0-9 and a-f is usually text in disguise.",
    ),
    (
        "Turn the wheel",
        "A CIPHER changes letters to hide a message.\n\
         The oldest kind moves each letter a fixed number of places:\n\
         move by 1 and A becomes B, B becomes C, and Z goes back to A.\n\
         ROT13 moves by 13. The alphabet has 26 letters, so doing it\n\
         twice brings every letter home.",
    ),
    (
        "A box of files",
        "An ARCHIVE is one file that holds other files, like a box.\n\
         ZIP is the most common one. You must unpack it to read what is in it.\n\
         'identify' looks at the first bytes and says what a file really is.\n\
         'unzip' takes the files out, next to the box.",
    ),
    (
        "What the player hides",
        "METADATA is information about a file, stored inside the file:\n\
         the title of a song, the camera of a photo, a comment.\n\
         Your music player shows only some of it.\n\
         'media' lists everything, including what nobody looks at.",
    ),
    (
        "After the picture ends",
        "A picture file says where its picture ENDS.\n\
         A viewer stops reading there, so anything added afterwards is\n\
         invisible on screen but still inside the file.\n\
         Hiding things like this is called STEGANOGRAPHY.",
    ),
    (
        "Read the program",
        "A PROGRAM is a file of instructions for the computer.\n\
         Finding out how a program works without its source code is called\n\
         REVERSE ENGINEERING. The easiest first move needs no skill at all:\n\
         read the text the program carries, such as its messages and passwords.\n\
         You do not need to run it. Do not run programs you do not trust.",
    ),
    (
        "Numbers are letters",
        "Every character has a number: A is 65, a is 97, { is 123.\n\
         The table of these numbers is called ASCII.\n\
         SOURCE CODE is the text a programmer writes. When it holds a list of\n\
         small numbers, ask whether they spell something.",
    ),
];

/// The one line to take away, shown when a lesson's problem is solved.
pub fn remember(title: &str) -> Option<&'static str> {
    const LINES: &[(&str, &str)] = &[
        ("Your first file", "Look before you act: ls, then cat."),
        (
            "Words inside noise",
            "On an unknown file, identify it, then run strings.",
        ),
        (
            "Your first decoding",
            "Letters, digits and a final = usually mean Base64.",
        ),
        (
            "Pairs of characters",
            "Only 0-9 and a-f means hex: two symbols, one byte.",
        ),
        (
            "Turn the wheel",
            "Brackets in place but odd letters: try ROT13 or a Caesar shift.",
        ),
        (
            "A box of files",
            "An archive must be opened; then look at what came out, again.",
        ),
        ("What the player hides", "Always read a media file's tags."),
        (
            "After the picture ends",
            "A picture that opens fine can still carry extra data.",
        ),
        (
            "Read the program",
            "Read a program's text before trying anything harder.",
        ),
        (
            "Numbers are letters",
            "A list of numbers from 32 to 126 is probably text.",
        ),
        (
            "A look at the bytes",
            "When a tool hides something, hex shows every byte.",
        ),
        ("Names can lie", "Trust the first bytes, never the name."),
        (
            "One layer at a time",
            "Decode one layer, look, then decide the next.",
        ),
        ("Try every shift", "When there are few keys, try them all."),
        (
            "Read it backwards",
            "Check the order, not only the letters.",
        ),
        ("Ones and zeros", "Groups of eight 0s and 1s are bytes."),
        (
            "Signs in an address",
            "%XX in an address is one byte written in hex.",
        ),
        (
            "One secret byte",
            "A one-byte XOR key has only 256 values: try them all.",
        ),
        (
            "file: what is this really?",
            "Run file on every file first, and again on what you extract.",
        ),
        (
            "strings: the readable parts",
            "strings finds text; it cannot find what is compressed or encrypted.",
        ),
        (
            "exiftool: the labels inside",
            "A comment field is free storage. Read it.",
        ),
        (
            "binwalk: files inside files",
            "Anything found after offset 0 deserves a look.",
        ),
        (
            "zsteg: hidden in the pixels",
            "zsteg is for PNG and BMP; JPEG hides data differently.",
        ),
        (
            "steghide: a locked compartment",
            "Passphrases are usually hidden elsewhere in the challenge.",
        ),
        (
            "tshark: read the network",
            "Start wide (protocols), then narrow to the odd one out.",
        ),
        (
            "rizin: facts about a program",
            "Strings beside a prompt, imports like strcmp: your first leads.",
        ),
        (
            "objdump: the machine's instructions",
            "Find the cmp: the program shows what it expects.",
        ),
        (
            "Ghidra: back to readable code",
            "Read the check function and write down each condition.",
        ),
        (
            "pngcheck: is the picture whole?",
            "pngcheck lists every chunk; text chunks often hold notes.",
        ),
        (
            "sqlite: read a database",
            "Dump every table, not only the one you expect.",
        ),
        (
            "pdftotext: the words in a PDF",
            "Invisible on screen is not invisible to a text extractor.",
        ),
        (
            "readelf: names left in a program",
            "Unstripped programs tell you their function names.",
        ),
        (
            "Counting letters",
            "Simple substitution keeps letter frequencies.",
        ),
        (
            "How long is the key?",
            "Find the key length first; then each column is easy.",
        ),
        (
            "Keys that repeat themselves",
            "Repeats in the ciphertext give away the key length.",
        ),
        ("Two messages, one pad", "A one-time pad is only safe once."),
        (
            "Keys that share a prime",
            "Always try gcd when you are given several RSA keys.",
        ),
        (
            "An exponent too small",
            "RSA needs padding; e = 3 without it is a gift.",
        ),
        ("One number, two locks", "Two users must never share n."),
        (
            "A private key too small",
            "A very large e often means a small d: try Wiener.",
        ),
        (
            "Measuring randomness",
            "Plot entropy to find the part of a file worth reading.",
        ),
        (
            "Carving files out",
            "Files can be recovered without any file system.",
        ),
        (
            "Which picture was touched?",
            "Hiding changes statistics even when the eye sees nothing.",
        ),
        (
            "Ask three times",
            "Independent readings correct each other.",
        ),
    ];
    LINES.iter().find(|l| l.0 == title).map(|l| l.1)
}

/// What a lesson says, before its files and steps are added.
struct Text {
    title: &'static str,
    intro: &'static str,
    source: &'static str,
    goal: &'static str,
}

/// A problem with a lesson in front of it, where each step says what to type, why, and what to
/// look for.
fn lesson(
    level: Level,
    field: &'static str,
    text: Text,
    files: Vec<(&'static str, Vec<u8>)>,
    steps: &[(&str, &'static str, &str)],
    flag: &str,
) -> Problem {
    Problem {
        level,
        field,
        title: text.title,
        goal: text.goal,
        intro: text.intro,
        source: text.source,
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
pub fn more_basics() -> Vec<Problem> {
    use Level::GetStarted as G;
    vec![
        lesson(G, FORENSICS, Text {
                title: "A look at the bytes",
                intro: "A HEX VIEW shows the bytes of a file two ways at once:\n\
                        on the left as hex numbers, on the right as letters.\n\
                        Bytes that are not letters appear as dots.\n\
                        It works on every file, so it helps when nothing else does.",
                source: "", goal: "See the raw bytes of a small file." },
            vec![("tag.bin", [b"\x01\x02".as_slice(), b"learn{see_hex}"].concat())],
            &[("hex tag.bin", "hex shows every byte, readable or not.", "dots for the first two bytes, then the flag on the right side")],
            "learn{see_hex}"),
        lesson(G, FORENSICS, Text {
                title: "Names can lie",
                intro: "The end of a name (.txt, .png, .zip) is only a label.\n\
                        Anyone can rename a file. The first bytes tell the truth:\n\
                        every kind of file starts with its own signature, its MAGIC BYTES.",
                source: "", goal: "A file called holiday.txt is not what it says." },
            vec![("holiday.txt", png_with(b"\nlearn{names_do_not_decide}\n"))],
            &[("identify holiday.txt", "Ask the file itself what it is.", "it says PNG picture, although the name says text"),
              ("strings holiday.txt", "Look for readable text, as with any binary file.", "the flag near the end")],
            "learn{names_do_not_decide}"),
        lesson(G, CRYPTO, Text {
                title: "One layer at a time",
                intro: "Data can be wrapped more than once, like a parcel inside a parcel.\n\
                        You take off one layer, look at what you got, then take off the next.\n\
                        Adding  > name  after a command SAVES its result in a new file,\n\
                        so the next command can use it.",
                source: "", goal: "This message was wrapped twice." },
            vec![("parcel.txt", b64(&hex(b"learn{one_layer_at_a_time}")))],
            &[("cat parcel.txt", "Always look first: the shape tells you the first layer.", "letters and digits, maybe =: the look of Base64"),
              ("from base64 parcel.txt > step.txt", "Remove the first layer and keep the result.", "a line saying the bytes were saved to step.txt"),
              ("cat step.txt", "Look again before guessing the next layer.", "only 0-9 and a-f: hex"),
              ("from hex step.txt", "Remove the second layer.", "the flag")],
            "learn{one_layer_at_a_time}"),
        lesson(G, CRYPTO, Text {
                title: "Try every shift",
                intro: "A CAESAR cipher moves every letter by the same number of places.\n\
                        There are only 25 ways to do it, so you can simply try them all\n\
                        and read down the list until one line is English.\n\
                        Trying every possibility is called BRUTE FORCE.",
                source: "", goal: "Someone shifted this message, and did not say by how much." },
            vec![("note.txt", crate::classic::shift_text("meet me at the gate and say learn{try_them_all}", 3).into_bytes())],
            &[("cat note.txt", "See that only the letters are wrong: spaces and brackets are in place.", "word shapes that look like a sentence"),
              ("caesar note.txt", "It prints the text moved back by every possible amount.", "one numbered line reads as English")],
            "learn{try_them_all}"),
        lesson(G, HIDDEN, Text {
                title: "Read it backwards",
                intro: "Sometimes nothing is encoded at all: only the order was changed.\n\
                        If a closing bracket } comes first and an opening one { comes later,\n\
                        try reading from the other end.",
                source: "", goal: "This text looks almost right." },
            vec![("mirror.txt", backwards(b"learn{mirror_reading}".to_vec()))],
            &[("cat mirror.txt", "Look at where the brackets are.", "it starts with } and ends with nrael"),
              ("reverse mirror.txt", "Turn the whole text around.", "the flag, the right way round")],
            "learn{mirror_reading}"),
        lesson(G, FORENSICS, Text {
                title: "Ones and zeros",
                intro: "Inside the computer every byte is eight BITS, each a 0 or a 1.\n\
                        01000001 is the number 65, which is the letter A.\n\
                        The places are worth 128 64 32 16 8 4 2 1: add the ones that hold 1.\n\
                        Type 'what bit' or 'what ascii' whenever a word is new.",
                source: "", goal: "A message written one bit at a time." },
            vec![("bits.txt", b"learn{eight_bits_make_a_letter}".iter().map(|b| format!("{b:08b}")).collect::<Vec<_>>().join(" ").into_bytes())],
            &[("what bit", "Start by knowing the word.", "one line that explains it"),
              ("cat bits.txt", "Look at the groups.", "groups of exactly eight 0s and 1s"),
              ("from binary bits.txt", "Each group becomes one letter.", "the flag")],
            "learn{eight_bits_make_a_letter}"),
        lesson(G, CRYPTO, Text {
                title: "Signs in an address",
                intro: "Web addresses cannot hold every character, so some are written as\n\
                        % followed by two hex symbols. %20 is a space, %41 is A.\n\
                        This is called URL ENCODING.",
                source: "", goal: "A link full of percent signs." },
            vec![("link.txt", b"learn{percent_then_hex}".iter().map(|b| format!("%{b:02X}")).collect::<String>().into_bytes())],
            &[("cat link.txt", "Look at the pattern.", "a % before every two symbols"),
              ("from url link.txt", "Turn each %XX back into its character.", "the flag")],
            "learn{percent_then_hex}"),
        lesson(G, CRYPTO, Text {
                title: "One secret byte",
                intro: "XOR compares two bits: the same gives 0, different gives 1.\n\
                        XOR every byte of a message with one KEY byte and it looks like noise.\n\
                        XOR with the same key again and the message returns.\n\
                        One byte has only 256 values, so a computer can try them all.",
                source: "", goal: "The message was scrambled with a single byte." },
            vec![("sealed.bin", xor(b"the word is learn{one_key_byte} well done", b"\x5a"))],
            &[("hex sealed.bin", "See that the bytes are not readable.", "bytes, but no words on the right"),
              ("xor sealed.bin", "With no key given, it tries all 256 and shows the most readable.", "one result reads as English")],
            "learn{one_key_byte}"),
    ]
}

/// Tool lessons teach a program, not a paper, so their `source` is empty.
#[rustfmt::skip]
pub fn tools() -> Vec<Problem> {
    use Level::Tools as T;
    let file = |name: &'static str, bytes: &[u8]| vec![(name, bytes.to_vec())];
    vec![
        lesson(T, FORENSICS, Text {
                title: "file: what is this really?",
                intro: "WHAT IT DOES  'file' reads the first bytes and names the kind of file.\n\
                        WHEN          First, on every file you are given.\n\
                        READ IT       'Zip archive', 'PNG image', 'ELF ... executable' (a Linux\n\
                        \x20             program). 'data' means it recognised nothing: suspect\n\
                        \x20             encryption, or a damaged beginning.\n\
                        USE IT        The answer decides your next tool.\n\
                        In the toolbox: First look. On your own terminal: file report.pdf",
                source: "", goal: "A 'PDF' that will not open. Find out what it is." },
            file("report.pdf", include_bytes!("../lab_files/report.pdf")),
            &[("tool file report.pdf", "Never trust the name.", "it says Zip archive, not PDF"),
              ("unzip report.pdf", "So treat it as what it is.", "a file named page.txt comes out"),
              ("cat page.txt", "Read it.", "the flag")],
            "learn{trust_the_bytes}"),
        lesson(T, FORENSICS, Text {
                title: "strings: the readable parts",
                intro: "WHAT IT DOES  Prints every run of readable characters in any file.\n\
                        WHEN          Unknown files, programs, memory and disk images.\n\
                        READ IT       Skim for flags, passwords, web addresses, file names and\n\
                        \x20             long odd-looking words (often Base64).\n\
                        USE IT        A promising word tells you what to decode or search for.\n\
                        On your own terminal: strings -n 6 radio.bin | grep -i flag",
                source: "", goal: "A radio station's data file." },
            file("radio.bin", include_bytes!("../lab_files/radio.bin")),
            &[("tool strings radio.bin", "Pull out the text without reading binary noise.", "a line beginning 'Station code:'")],
            "learn{listen_to_strings}"),
        lesson(T, HIDDEN, Text {
                title: "exiftool: the labels inside",
                intro: "WHAT IT DOES  Lists the metadata of pictures, documents, audio, video.\n\
                        WHEN          Any media or document file.\n\
                        READ IT       Comment, Artist, Author, Description, Software, GPS and\n\
                        \x20             dates. Skip the technical lines (size, resolution).\n\
                        USE IT        A comment may be the flag, a password for another tool,\n\
                        \x20             or encoded text.\n\
                        In the toolbox: Files and images. Terminal: exiftool holiday.jpg",
                source: "", goal: "A holiday photo carries a comment." },
            file("holiday.jpg", include_bytes!("../lab_files/holiday.jpg")),
            &[("tool exiftool holiday.jpg", "Read every tag the photo carries.", "the line starting 'Comment'")],
            "learn{look_at_the_tags}"),
        lesson(T, FORENSICS, Text {
                title: "binwalk: files inside files",
                intro: "WHAT IT DOES  Scans for the signatures of other files hidden inside.\n\
                        WHEN          A file is bigger than it should be, or firmware.\n\
                        READ IT       Each line is an offset (where) and a kind (what). The\n\
                        \x20             line at offset 0 is the file itself. Anything later was\n\
                        \x20             put inside or glued on.\n\
                        USE IT        Extract it: 'binwalk -e', or unzip for an archive.\n\
                        In the toolbox: Files and images",
                source: "", goal: "A picture of a boat is heavier than it looks." },
            file("boat.png", include_bytes!("../lab_files/boat.png")),
            &[("tool binwalk boat.png", "See what is inside besides the picture.", "a Zip archive at a later offset, holding cargo.txt"),
              ("unzip boat.png", "Take the hidden archive out.", "cargo.txt appears"),
              ("cat cargo.txt", "Read the cargo.", "the flag")],
            "learn{binwalk_saw_the_zip}"),
        lesson(T, HIDDEN, Text {
                title: "zsteg: hidden in the pixels",
                intro: "WHAT IT DOES  Reads the lowest bits of PNG and BMP colours in many orders.\n\
                        WHEN          A PNG looks normal and the other checks found nothing.\n\
                        READ IT       'b1,rgb,lsb,xy' means: 1 bit, colours red-green-blue,\n\
                        \x20             lowest bit, left to right then down. Look for 'text:'\n\
                        \x20             entries that read as words. Most others are chance.\n\
                        USE IT        Extract the winner: zsteg -E b1,rgb,lsb,xy quiet.png\n\
                        In the toolbox: Hidden data (stego)",
                source: "", goal: "A quiet little picture." },
            file("quiet.png", include_bytes!("../lab_files/quiet.png")),
            &[("tool zsteg quiet.png", "Try every common way of hiding in the bits.", "the entry marked b1,rgb,lsb,xy")],
            "learn{zsteg_reads_low_bits}"),
        lesson(T, HIDDEN, Text {
                title: "steghide: a locked compartment",
                intro: "WHAT IT DOES  Takes out data that steghide hid in a JPEG, BMP or WAV.\n\
                        WHEN          You have such a file AND a passphrase, usually found\n\
                        \x20             elsewhere in the challenge. It does not guess passwords.\n\
                        READ IT       'wrote extracted data to ...' means it worked.\n\
                        \x20             'could not extract' means wrong passphrase or no data.\n\
                        USE IT        Run 'file' on what came out: it may be another layer.\n\
                        In the toolbox: Hidden data (stego)",
                source: "", goal: "The cat keeps a secret. Its owner's favourite flower is the tulip." },
            file("cat.jpg", include_bytes!("../lab_files/cat.jpg")),
            &[("tool steghide cat.jpg tulip", "The goal gave away the passphrase.", "the extracted line at the end")],
            "learn{passphrase_opens_it}"),
        lesson(T, FORENSICS, Text {
                title: "tshark: read the network",
                intro: "WHAT IT DOES  Reads a saved CAPTURE of network traffic (.pcap).\n\
                        \x20             It reads a file only; it listens to nothing.\n\
                        WHEN          The challenge gives you a .pcap or .pcapng file.\n\
                        READ IT       See which protocols there are, then list the web\n\
                        \x20             requests or names looked up, and find the odd one.\n\
                        USE IT        Data hides in addresses, form fields and transferred files.\n\
                        In the toolbox: Forensics. (Wireshark shows the same in windows.)",
                source: "", goal: "Someone visited a shop. One page they asked for is strange." },
            file("web.pcap", include_bytes!("../lab_files/web.pcap")),
            &[("tool tshark web.pcap > pages.txt", "List every web request and keep the list.", "a line saying it was saved"),
              ("cat pages.txt", "Compare the pages: one does not belong.", "the odd page contains %7B and %7D"),
              ("from url pages.txt", "%7B is how a web address writes {.", "the flag")],
            "learn{seen_on_the_wire}"),
        lesson(T, REVERSE, Text {
                title: "rizin: facts about a program",
                intro: "WHAT IT DOES  Reads a program's structure without running it.\n\
                        WHEN          You are given a program (ELF for Linux, PE for Windows).\n\
                        READ IT       In the strings view, '.rodata' is the program's fixed text:\n\
                        \x20             messages and often passwords. The 'imports' view lists\n\
                        \x20             functions it borrows, such as strcmp (compares text).\n\
                        USE IT        A string beside a prompt is a candidate password.\n\
                        In the toolbox: Reverse engineering. Terminal: rz-bin -zz door",
                source: "", goal: "A door asks for a password." },
            file("door", include_bytes!("../lab_files/door")),
            &[("tool rizin door", "List the text the program carries, with its section.", "the .rodata line after 'Password:'")],
            "learn{rizin_reads_it}"),
        seen(lesson(T, REVERSE, Text {
                title: "objdump: the machine's instructions",
                intro: "WHAT IT DOES  Turns a program's bytes back into ASSEMBLY, the\n\
                        \x20             step-by-step instructions of the processor.\n\
                        WHEN          You need to know exactly what a small function does.\n\
                        READ IT       Lines are: address, bytes, instruction. '<name>:' starts\n\
                        \x20             a function. 'cmp a,b' COMPARES two values: that is\n\
                        \x20             where a program checks your input. 0x means hex.\n\
                        USE IT        The value beside cmp is often the answer.",
                source: "", goal: "A vault opens for one number. The flag is learn{N}." },
            file("vault", include_bytes!("../lab_files/vault")),
            &[("tool objdump vault", "Read the instructions of each function.", "inside <check_code>, the cmp line with 0x7a69"),
              ("echo 7a69 > code.txt", "Keep the hex number you found.", "a line saying it was saved"),
              ("cat code.txt", "0x7a69 is 7*4096 + 10*256 + 6*16 + 9 = 31337 in ordinary numbers.", "your number. Work it out, then: submit learn{31337}")],
            "learn{31337}"), "7a69"),
        seen(lesson(T, REVERSE, Text {
                title: "Ghidra: back to readable code",
                intro: "WHAT IT DOES  Ghidra DECOMPILES a program: it rebuilds C-like code from\n\
                        \x20             the machine instructions. It does not run the program.\n\
                        WHEN          The logic is too long to follow in assembly.\n\
                        READ IT       Find the function that checks input. 'param_1' is the text\n\
                        \x20             you typed; 'param_1[6]' is its 7th character (counting\n\
                        \x20             starts at 0). Names like uVar1 were invented by Ghidra.\n\
                        USE IT        Write down what each position must equal, in order.\n\
                        In the toolbox: Reverse engineering. It is slow: give it a minute.",
                source: "", goal: "A gate checks your password one letter at a time." },
            file("gate", include_bytes!("../lab_files/gate")),
            &[("tool ghidra gate", "Get the check back as readable code.",
               "check_password. *param_1 is position 0; 0xb, 0xc, 0xd are 11, 12, 13. Put the letters of positions 0 to 13 in order")],
            "learn{decoded}"), "param_1[6] == 'd'"),
        lesson(T, FORENSICS, Text {
                title: "pngcheck: is the picture whole?",
                intro: "WHAT IT DOES  Reads a PNG chunk by chunk and checks each one.\n\
                        WHEN          A PNG will not open, or you suspect hidden notes.\n\
                        READ IT       A PNG is a list of CHUNKS. IHDR holds the size, IDAT the\n\
                        \x20             pixels, IEND ends it. tEXt chunks hold free text.\n\
                        \x20             'CRC error' means someone changed a chunk by hand.\n\
                        USE IT        Read the text chunks; repair what is reported broken.\n\
                        In the toolbox: Files and images. Terminal: pngcheck -v -t card.png",
                source: "", goal: "A small card with a note inside." },
            file("card.png", include_bytes!("../lab_files/card.png")),
            &[("tool pngcheck card.png", "List the chunks and print their text.", "the tEXt chunk and the line under it")],
            "learn{chunks_can_talk}"),
        lesson(T, FORENSICS, Text {
                title: "sqlite: read a database",
                intro: "WHAT IT DOES  Prints a SQLite database as the commands that rebuild it.\n\
                        WHEN          A .db or .sqlite file: phones and browsers use them.\n\
                        READ IT       CREATE TABLE lines show the columns; each INSERT INTO\n\
                        \x20             line is one row of data.\n\
                        USE IT        Look for accounts, notes, messages and odd values.\n\
                        In the toolbox: Forensics. Terminal: sqlite3 shop.db .dump",
                source: "", goal: "A shop's database. One note is not like the others." },
            file("shop.db", include_bytes!("../lab_files/shop.db")),
            &[("tool sqlite shop.db", "Read every table and row.", "the row for the user admin")],
            "learn{look_in_every_table}"),
        lesson(T, HIDDEN, Text {
                title: "pdftotext: the words in a PDF",
                intro: "WHAT IT DOES  Pulls out all the text of a PDF, visible or not.\n\
                        WHEN          Any PDF in a challenge.\n\
                        READ IT       Compare with what a viewer shows. Extra lines were\n\
                        \x20             hidden: white text, tiny text, text under a picture.\n\
                        USE IT        Then check metadata (exiftool) and attachments.\n\
                        In the toolbox: Files and images. Terminal: pdftotext notes.pdf -",
                source: "", goal: "The page shows one dull line. Is that all?" },
            file("notes.pdf", include_bytes!("../lab_files/notes.pdf")),
            &[("tool pdftotext notes.pdf", "Ask for every word on the page.", "a second line that the page does not show")],
            "learn{white_on_white}"),
        seen(lesson(T, REVERSE, Text {
                title: "readelf: names left in a program",
                intro: "WHAT IT DOES  Reads the tables of an ELF program.\n\
                        WHEN          To see what a program contains before disassembling.\n\
                        READ IT       In the symbol table, FUNC lines are functions. The last\n\
                        \x20             column is the name the programmer gave it.\n\
                        USE IT        A telling name points to the function to study next.\n\
                        The flag here is learn{NAME}, the name of the odd function.",
                source: "", goal: "One function's name is the secret: learn{NAME}." },
            file("keys", include_bytes!("../lab_files/keys")),
            &[("tool readelf keys", "List the names inside the program.", "among open_the_gate and close_the_gate, one name stands out")],
            "learn{unlock_with_sesame}"), "unlock_with_sesame"),
    ]
}

/// Numbers made from blocks of the text, most significant byte first.
fn blocks(text: &[u8], size: usize) -> impl Iterator<Item = u128> {
    text.chunks(size)
        .map(|c| c.iter().fold(0u128, |n, &b| (n << 8) | u128::from(b)))
}

fn listed(v: impl Iterator<Item = u128>) -> String {
    v.map(|n| n.to_string()).collect::<Vec<_>>().join(", ")
}

/// Repeatable random-looking bytes.
fn random(state: &mut u64, n: usize) -> Vec<u8> {
    (0..n)
        .map(|_| {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            (*state >> 24) as u8
        })
        .collect()
}

#[rustfmt::skip]
pub fn methods() -> Vec<Problem> {
    use Level::Method as M;
    let pad: Vec<u8> = noise(31, 80).iter().enumerate().map(|(i, b)| b ^ (i as u8).wrapping_mul(37)).collect();
    let one = b"the meeting point is the north gate at nine";
    let two = b"learn{one_pad_used_twice} burn after reading";
    let story = format!("{STORY}{STORY}The word the keeper wrote was learn{{key_length_found}} and no other.");
    let counted = format!("{STORY}Keep the words learn{{count_the_letters}} safe.");

    // Primes just below 2^31; the first is used in both keys.
    let (p, q1, q2) = (2_147_483_647u128, 2_147_483_629u128, 2_147_483_587u128);
    let (n1, n2, e) = (p * q1, p * q2, 65_537u128);
    let sealed = listed(blocks(b"learn{shared_prime_breaks_it}", 6).map(|m| power(m, e, n1)));
    let cubes = listed(blocks(b"learn{three_is_too_small}", 4).map(|m| m * m * m));

    // The same phrases again and again, so that repeats exist.
    let repeating = format!("{STORY}{STORY}{STORY}The last word was learn{{gaps_give_length}} indeed.");
    let first = listed(blocks(b"learn{same_n_twice}", 6).map(|m| power(m, 17, n1)));
    let second = listed(blocks(b"learn{same_n_twice}", 6).map(|m| power(m, e, n1)));
    // A key with a deliberately small d, and the public exponent that matches it.
    let small_d = 2011u128;
    let big_e = inverse(small_d, (p - 1) * (q1 - 1)).unwrap_or(1);
    let quick = listed(blocks(b"learn{small_d_leaks}", 6).map(|m| power(m, big_e, n1)));

    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut mixed = random(&mut state, 1024);
    let mut note = b"Operator note: the password is learn{low_entropy_text} ".to_vec();
    note.resize(512, b' ');
    mixed.extend(note);
    mixed.extend(random(&mut state, 1024));

    let mut dump = random(&mut state, 300);
    dump.extend(synth::synthetic_png(16, 16));
    dump.extend(random(&mut state, 200));
    dump.extend(zip("found.txt", b"learn{carved_out_whole}\n"));
    dump.extend(random(&mut state, 100));

    // Two pictures that look alike. One carries a message in every lowest bit.
    let pixel = |i: u32| -> u8 { ((i % 64) * 3 + (i / 64) * 2) as u8 & 0xfe };
    let mut message = b"learn{odd_and_even_tell}\0".to_vec();
    message.extend(random(&mut state, 512 - message.len()));
    let bit = |i: u32| (message[(i / 8) as usize] >> (7 - i % 8)) & 1;
    let clean: Vec<u8> = (0..4096).map(pixel).collect();
    let sent: Vec<u8> = (0..4096).map(|i| pixel(i) | bit(i)).collect();

    vec![
        lesson(M, CRYPTO, Text {
                title: "Counting letters",
                intro: "THE METHOD  In any language some letters are far commoner than others.\n\
                        In English, e leads, then t, a, o. A simple cipher changes which\n\
                        symbol stands for e, but not how often it appears.\n\
                        HISTORY  Al-Kindi described this in 9th-century Baghdad: breaking a\n\
                        cipher by study instead of guessing.",
                source: "I. A. Al-Kadi, 'Origins of cryptology: the Arab contributions', Cryptologia 16(2), 1992, pp. 97-126.",
                goal: "Break this shifted text by counting." },
            vec![("message.txt", crate::classic::shift_text(&counted, 11).into_bytes())],
            &[("freq message.txt", "Count the letters before guessing anything.", "which letter is commonest, and the shift it suggests"),
              ("caesar message.txt", "Check the suggestion.", "the line numbered with that shift reads as English")],
            "learn{count_the_letters}"),
        lesson(M, CRYPTO, Text {
                title: "How long is the key?",
                intro: "THE METHOD  A Vigenere cipher shifts letters using a repeating word,\n\
                        which evens out the counts. But cut the text into as many columns as\n\
                        the key is long, and each column is a plain shift again. The INDEX OF\n\
                        COINCIDENCE (the chance two letters match) jumps back to the English\n\
                        value at the right length.",
                source: "W. F. Friedman, 'The Index of Coincidence and Its Applications in Cryptography', Riverbank Publication No. 22, 1922.",
                goal: "Find the key of this cipher without being told anything." },
            vec![("message.txt", vigenere(&story, "harbor"))],
            &[("keylen message.txt", "Measure every key length from 1 to 10.", "the highest value is at 6. 3 rises part of the way only because it is half of 6"),
              ("vkey message.txt 6", "Solve the six columns one by one by letter counts.", "a real word as the key"),
              ("vigenere message.txt harbor", "Undo the cipher.", "English, with the flag at the end")],
            "learn{key_length_found}"),
        lesson(M, CRYPTO, Text {
                title: "Two messages, one pad",
                intro: "THE METHOD  XOR with a random key used ONCE cannot be broken. Used\n\
                        twice, XOR of the two ciphertexts removes the key and leaves the two\n\
                        messages mixed. Guess a word in one (a CRIB) and the same place of the\n\
                        other appears. Extend the guess, and repeat.",
                source: "J. Mason, K. Watkins, J. Eisner, A. Stubblefield, 'A natural language approach to automated cryptanalysis of two-time pads', ACM CCS 2006, doi:10.1145/1180405.1180435.",
                goal: "Two messages were encrypted with the same key." },
            vec![("one.bin", xor(one, &pad)), ("two.bin", xor(two, &pad))],
            &[("crib one.bin two.bin learn{", "A flag starts with learn{ : that is a free guess.", "at place 0 the other message says 'the me'"),
              ("crib one.bin two.bin the meeting point is the north gate at ni", "'the me' suggests 'the meeting...'. Guess longer and longer.", "the line at place 0 shows the flag")],
            "learn{one_pad_used_twice}"),
        lesson(M, CRYPTO, Text {
                title: "Keys that share a prime",
                intro: "THE METHOD  An RSA key holds n = p x q, two secret primes. Finding them\n\
                        from n alone is hard. But if two keys were made with a weak random\n\
                        generator and share p, the greatest common divisor of the two n gives\n\
                        p at once. The authors found many such keys on real internet devices.\n\
                        These numbers are tiny so you can see them. Real ones are far longer.",
                source: "N. Heninger, Z. Durumeric, E. Wustrow, J. A. Halderman, 'Mining Your Ps and Qs', USENIX Security 2012.",
                goal: "Two public keys, and a message for the first one." },
            vec![("keys.txt", format!("n1 = {n1}\nn2 = {n2}\ne = {e}\nc = {sealed}\n").into_bytes())],
            &[("cat keys.txt", "See what you have: two n, one e, and the ciphertext c.", "n1 and n2 are different"),
              ("gcd keys.txt", "Ask what the two keys have in common.", "a number larger than 1: a shared prime"),
              ("rsa keys.txt 2147483647", "With one prime you can rebuild the private key.", "the message")],
            "learn{shared_prime_breaks_it}"),
        lesson(M, CRYPTO, Text {
                title: "An exponent too small",
                intro: "THE METHOD  RSA encrypts as c = m^e mod n. With e = 3 and a short\n\
                        message with no padding, m^3 stays smaller than n, so the 'mod n'\n\
                        never happens. The plain cube root of c is the message.",
                source: "D. Boneh, 'Twenty Years of Attacks on the RSA Cryptosystem' Notices of the AMS 46(2), 1999, pp. 203-213 (low public exponent).",
                goal: "Short blocks were encrypted with e = 3 and no padding." },
            vec![("sent.txt", format!("e = 3\nn is far larger than any number below\nc = {cubes}\n").into_bytes())],
            &[("cat sent.txt", "Look at the exponent.", "e = 3, and no padding is mentioned"),
              ("cuberoot sent.txt", "Take the ordinary cube root of each number.", "every number is an exact cube, and the message appears")],
            "learn{three_is_too_small}"),
        lesson(M, FORENSICS, Text {
                title: "Measuring randomness",
                intro: "THE METHOD  ENTROPY measures surprise per byte, from 0 to 8. English\n\
                        text is about 4 to 5. Encrypted or compressed data is near 8. Listing\n\
                        it block by block shows where a file changes character, so you know\n\
                        where to look.",
                source: "R. Lyda, J. Hamrock, 'Using Entropy Analysis to Find Encrypted and Packed Malware', IEEE Security & Privacy 5(2), 2007, pp. 40-45.",
                goal: "Something ordinary sits inside random data." },
            vec![("disk.bin", mixed)],
            &[("entropy disk.bin", "Find the part that is unlike the rest.", "one block much lower than the others"),
              ("strings disk.bin", "Low entropy often means text: read it.", "a line starting 'Operator note:'")],
            "learn{low_entropy_text}"),
        lesson(M, FORENSICS, Text {
                title: "Carving files out",
                intro: "THE METHOD  A deleted or buried file has lost its name, but it still\n\
                        begins and ends with its kind's signature. A CARVER scans the raw\n\
                        bytes for those and cuts the files out.",
                source: "G. G. Richard III, V. Roussev, 'Scalpel: A Frugal, High Performance File Carver', DFRWS 2005.",
                goal: "A raw dump with files somewhere inside." },
            vec![("dump.bin", dump)],
            &[("carve dump.bin", "Search for where files begin and end.", "a png and a zip, with their offsets"),
              ("unzip carved-2.zip", "Open the archive you recovered.", "found.txt comes out"),
              ("cat found.txt", "Read it.", "the flag")],
            "learn{carved_out_whole}"),
        lesson(M, HIDDEN, Text {
                title: "Which picture was touched?",
                intro: "THE METHOD  Hiding a message in the lowest bits overwrites them with\n\
                        what looks like coin tosses, so values that differ only in that bit\n\
                        become about equally common. A statistical test can see it.\n\
                        HERE  Count how often each pair 2k / 2k+1 appears (their idea, without\n\
                        the final statistics test).",
                source: "A. Westfeld, A. Pfitzmann, 'Attacks on Steganographic Systems', Information Hiding 1999, LNCS 1768.",
                goal: "Two pictures look the same. One of them speaks." },
            vec![("first.png", synth::gray_png(64, 64, &clean)), ("second.png", synth::gray_png(64, 64, &sent))],
            &[("pairs first.png", "Measure the first picture.", "in each pair one value is common and the other never appears"),
              ("pairs second.png", "Measure the other.", "the two counts of each pair are now close: the bits were overwritten"),
              ("lsb second.png", "Read the bits of the suspicious one.", "the flag at the start")],
            "learn{odd_and_even_tell}"),
        lesson(M, HIDDEN, Text {
                title: "Ask three times",
                intro: "THE METHOD  Reading text from a picture or a bad copy makes random\n\
                        mistakes. Different readings rarely make the same mistake in the same\n\
                        place, so keep, at each position, the character most of them agree\n\
                        on. This app does it for text in pictures.",
                source: "D. Lopresti, J. Zhou, 'Using consensus sequence voting to correct OCR errors', Computer Vision and Image Understanding 67(1), 1997, pp. 39-47.",
                goal: "Three damaged copies of one note." },
            vec![("a.txt", b"the flag is 1earn{three_readimgs_agree}".to_vec()),
                 ("b.txt", b"thc flag is learn{thrce_readings_agree}".to_vec()),
                 ("c.txt", b"the f1ag is learn{three_readings_agnee}".to_vec())],
            &[("cat a.txt", "See how one copy is wrong.", "a few letters are off"),
              ("vote a.txt b.txt c.txt", "Let the three copies vote on every position.", "a clean line with the flag")],
            "learn{three_readings_agree}"),
        lesson(M, CRYPTO, Text {
                title: "Keys that repeat themselves",
                intro: "THE METHOD  In a Vigenere cipher, the same words under the same part\n\
                        of the key give the same ciphertext. So the distance between two\n\
                        repeated groups is usually a multiple of the key length. Find the\n\
                        length that divides those distances.",
                source: "F. W. Kasiski, 'Die Geheimschriften und die Dechiffrir-Kunst', E. S. Mittler und Sohn, Berlin, 1863.",
                goal: "Find the key length from repeats alone." },
            vec![("message.txt", vigenere(&repeating, "harbor"))],
            &[("repeats message.txt", "Look for groups that come back, and measure the gaps.", "6 divides every distance"),
              ("vkey message.txt 6", "Now solve the six columns.", "a real word as the key"),
              ("vigenere message.txt harbor", "Read the message.", "the flag at the end")],
            "learn{gaps_give_length}"),
        lesson(M, CRYPTO, Text {
                title: "One number, two locks",
                intro: "THE METHOD  If the same message is sent to two people who share n but\n\
                        have different exponents e1 and e2 with no common factor, whole\n\
                        numbers a and b exist with a*e1 + b*e2 = 1. Then c1^a * c2^b = m.\n\
                        No prime is ever found: the key is not needed.",
                source: "D. Boneh, 'Twenty Years of Attacks on the RSA Cryptosystem', Notices of the AMS 46(2), 1999, pp. 203-213 (common modulus).",
                goal: "One message, encrypted twice." },
            vec![("keys.txt", format!("n = {n1}\ne1 = 17\ne2 = {e}\nc1 = {first}\nc2 = {second}\n").into_bytes())],
            &[("cat keys.txt", "Compare what the two copies have in common.", "one n, two exponents"),
              ("common keys.txt", "Combine the two ciphertexts.", "the message")],
            "learn{same_n_twice}"),
        lesson(M, CRYPTO, Text {
                title: "A private key too small",
                intro: "THE METHOD  A small private exponent d makes decryption fast, and\n\
                        unsafe. e*d = 1 + k*phi, so e/n is very close to k/d. The CONTINUED\n\
                        FRACTION of e/n lists the best small fractions near it, and one of\n\
                        them is k/d. It works while d is below about a quarter power of n.",
                source: "M. J. Wiener, 'Cryptanalysis of Short RSA Secret Exponents', IEEE Transactions on Information Theory 36(3), 1990, pp. 553-558.",
                goal: "This key was made to decrypt quickly." },
            vec![("key.txt", format!("n = {n1}\ne = {big_e}\nc = {quick}\n").into_bytes())],
            &[("cat key.txt", "Look at the size of e.", "e is huge, almost as long as n: a hint that d is small"),
              ("wiener key.txt", "Try each fraction of e/n.", "the small d, the two primes and the message")],
            "learn{small_d_leaks}"),
    ]
}
