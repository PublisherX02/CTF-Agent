//! Build helpers, written in Rust like everything else here.
//!
//!   xtask fixtures DIR                     make the made-up challenges the self-test uses
//!   xtask package --bin PATH --out DIR     assemble the release folder with checksums
//!
//! `fixtures` runs inside the Kali image. A few challenges need an outside program to build
//! (steghide, ffmpeg, gcc, mkfs...). Those are skipped with a note when the program is absent.

mod bench;
mod fixtures;
mod package;

use anyhow::{Result, bail};
use std::path::PathBuf;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("fixtures") => {
            let dir = PathBuf::from(args.get(1).map(String::as_str).unwrap_or("/fixtures"));
            fixtures::make_all(&dir)
        }
        Some("bench") => bench::run(&args[1..]),
        Some("package") => {
            let get = |flag: &str| {
                args.iter()
                    .position(|a| a == flag)
                    .and_then(|i| args.get(i + 1))
                    .map(PathBuf::from)
            };
            let (Some(bin), Some(out)) = (get("--bin"), get("--out")) else {
                bail!("usage: xtask package --bin PATH --out DIR [--docs DIR]")
            };
            package::make(&bin, &out, get("--docs").as_deref())
        }
        _ => bail!("usage: xtask fixtures DIR | xtask package --bin PATH --out DIR"),
    }
}
