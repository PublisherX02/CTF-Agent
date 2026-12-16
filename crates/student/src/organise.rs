//! How the toolbox is laid out: the kind of challenge, then the job, then the tool.
//! One row per tool, so the whole toolbox can be read and checked in one place.

/// One kind of challenge and its jobs. A job lists tools as (id, plain name). An id starting
/// with `@` is a helper built into this program.
pub struct Category {
    pub name: &'static str,
    pub jobs: &'static [Job],
}

pub type Job = (&'static str, &'static [(&'static str, &'static str)]);

pub const CATEGORIES: &[Category] = &[
    Category {
        name: "Crypto",
        jobs: &[
            (
                "Decode something",
                &[(
                    "@decode",
                    "Try the usual decodings (base64, hex, rot13 and more)",
                )],
            ),
            ("Identify a hash", &[("nth", "Which kind of hash is this")]),
            (
                "Look at keys, certificates and encrypted files",
                &[
                    ("openssl_rsa_pub", "Show an RSA public key"),
                    ("openssl_x509", "Show a certificate"),
                    ("gpg_packets", "Look inside an encrypted or signed file"),
                ],
            ),
            (
                "Break encryption",
                &[
                    ("xortool", "Break repeating-key XOR"),
                    ("rsactftool", "Attack a weak RSA key"),
                    ("factor", "Split a number into primes"),
                ],
            ),
        ],
    },
    Category {
        name: "Reverse engineering",
        jobs: &[
            (
                "Find out what the program is",
                &[
                    ("diec", "Which compiler or packer made this program"),
                    ("checksec", "Which protections the program has"),
                    ("capa", "What the program is able to do"),
                    ("rizin_info", "Facts about the program"),
                    ("upx_test", "Is the program packed with UPX"),
                ],
            ),
            (
                "Turn it back into source code",
                &[
                    ("ghidra_decompile", "Turn the program back into C code"),
                    ("jadx_decompile", "Turn an Android app back into Java"),
                    ("apktool_decode", "Unpack an Android app"),
                    ("pyinstxtractor", "Take apart a packed Python program"),
                    ("upx_unpack", "Unpack a UPX-packed program"),
                ],
            ),
            (
                "Read the inside",
                &[
                    ("objdump", "Read the machine instructions"),
                    ("readelf", "Structure of a Linux program"),
                    ("nm", "Names of the functions and variables"),
                    ("rizin_functions", "List the functions"),
                    ("ropgadget", "Find code pieces for ROP"),
                ],
            ),
            (
                "Run it and watch (inside a VM only)",
                &[
                    ("gdb_memdump", "Show the text it builds in memory"),
                    ("gdb_trace", "Show what it compares your input with"),
                ],
            ),
        ],
    },
    Category {
        name: "Forensics",
        jobs: &[
            (
                "Find out what a file is",
                &[
                    ("file", "Identify the file type"),
                    ("exiftool", "Read the hidden description tags (metadata)"),
                    ("strings", "Show the readable text"),
                    ("strings_utf16", "Show 16-bit text (Windows style)"),
                    ("xxd", "Show the raw bytes"),
                ],
            ),
            (
                "Network captures",
                &[
                    ("capinfos", "Summary of the capture"),
                    ("tshark_summary", "Read the packets"),
                    ("tshark_dns_names", "Every DNS name asked"),
                    ("tshark_http_forms", "Data sent through web forms"),
                    ("tshark_http_objects", "Save the files sent over the web"),
                    ("tshark_icmp", "Data carried in ping packets"),
                    ("tcpflow", "Rebuild the conversations"),
                ],
            ),
            (
                "Disk and memory images",
                &[
                    ("mmls", "List the partitions"),
                    ("fsstat", "Details of the file system"),
                    ("fls", "List the files, deleted ones too"),
                    ("icat", "Read one file from a disk image"),
                    ("tsk_recover", "Recover every file from a disk image"),
                    ("reglookup", "Read a Windows registry file"),
                    ("vol3", "Analyse a memory dump"),
                ],
            ),
            (
                "Documents and databases",
                &[
                    ("pdfid", "Spot suspicious parts of a PDF"),
                    ("pdftotext", "Get the text of a PDF"),
                    ("pdf_parser", "Look at the objects inside a PDF"),
                    ("olevba", "Show the macros in an Office file"),
                    ("sqlite_dump", "Print a database"),
                ],
            ),
            (
                "Open archives",
                &[
                    ("unzip_list", "List what is in the ZIP"),
                    ("unzip_extract", "Extract a ZIP"),
                    ("sevenzip_extract", "Extract the archive"),
                    ("unzip_pass", "Extract a ZIP with a given password"),
                    ("sevenzip_pass", "Extract an archive with a given password"),
                ],
            ),
            (
                "Recover files and data",
                &[
                    ("foremost", "Recover files from raw data"),
                    ("bulk_extractor", "Collect emails, links and numbers"),
                ],
            ),
        ],
    },
    Category {
        name: "Hidden data (steganography)",
        jobs: &[
            (
                "Files hidden inside files",
                &[("binwalk", "Find files hidden inside this one")],
            ),
            (
                "Pictures",
                &[
                    ("zsteg", "Data hidden in PNG or BMP pixels"),
                    ("steghide_info", "Is something hidden in this JPEG or WAV"),
                    ("steghide_extract", "Take out data hidden with steghide"),
                    ("zbarimg", "Read a QR code or barcode"),
                    ("tesseract", "Read the text in a picture"),
                    ("identify", "Picture details"),
                    ("pngcheck", "Check a PNG for damage or extra data"),
                    ("@png", "Check and repair a PNG picture"),
                ],
            ),
            (
                "Sound and video",
                &[
                    ("@media", "Explore the hidden tags of an MP3 or MP4"),
                    ("@audio", "Listen for phone keypad tones and Morse"),
                    ("sox_spectrogram", "Draw the sound, to see hidden writing"),
                    ("sstv_decode", "Turn a radio picture signal into a picture"),
                    ("ffprobe", "Every stream in a sound or video file"),
                    ("mediainfo", "Sound and video details"),
                    ("ffmpeg_audio_wav", "Take the sound out of a video"),
                    ("ffmpeg_frames", "Save pictures from a video"),
                ],
            ),
            (
                "Hidden in text",
                &[("stegsnow", "Text hidden in spaces and tabs")],
            ),
        ],
    },
];

/// The plain name of a tool or built-in step.
pub fn plain_name(id: &str) -> &str {
    let builtin = match id {
        "script_checkfn" => "Solve the password check in the source",
        "script_invert" => "Work the password check backwards",
        "script_gates" => "Read the source and the challenge wording",
        "script_extra" => "Try more decoders and hidden bytes",
        "script_math" => "Attack weak cryptography",
        "script_run" => "Run the challenge script",
        "script_angr" => "Search the program's paths for the winning input",
        "script_rsa" => "Attack weak RSA",
        "script_crypto" => "Attack weak cryptography in the script",
        "builtin_classic" => "Try the classic ciphers",
        "builtin_try" => "Try the found input on the program",
        "builtin_bytepipe" => "Try chains of decodings",
        "builtin_pngfix" => "Repair the PNG",
        "builtin_binscan" => "Scan the program",
        "builtin_circ" => "Solve the logic circuit",
        "builtin_pairxor" => "Combine two files with XOR",
        _ => "",
    };
    if !builtin.is_empty() {
        return builtin;
    }
    CATEGORIES
        .iter()
        .flat_map(|c| c.jobs)
        .flat_map(|(_, tools)| tools.iter())
        .find(|row| row.0 == id)
        .map_or(id, |row| row.1)
}

/// A report with the internal step names replaced by what each step does.
pub fn friendly(text: &str) -> String {
    let re = regex::Regex::new(r"\b(?:script|builtin)_[a-z]+\b").expect("fixed pattern");
    re.replace_all(text, |c: &regex::Captures| plain_name(&c[0]).to_string())
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::Catalogue;

    #[test]
    fn every_tool_is_listed_once_and_every_row_is_a_real_tool() {
        let catalogue = Catalogue::embedded().unwrap();
        let mut listed: Vec<&str> = CATEGORIES
            .iter()
            .flat_map(|c| c.jobs)
            .flat_map(|(_, tools)| tools.iter().map(|t| t.0))
            .filter(|id| !id.starts_with('@'))
            .collect();
        listed.sort_unstable();
        let mut real: Vec<String> = catalogue
            .categories()
            .iter()
            .flat_map(|c| catalogue.in_category(c))
            .map(|t| t.id.clone())
            .collect();
        real.sort_unstable();
        assert_eq!(listed, real);
    }
}
