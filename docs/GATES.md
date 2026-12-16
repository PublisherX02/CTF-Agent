# Thinking gates (student edition)

A gate is a **cue** (something true about a file or the challenge text), an **action** (tools) and a
**verify** step (what must hold before an answer is reported). Cues use file structure and wording,
never challenge names.

## Data this map comes from

230 offline challenges (only what a competitor gets): NYU CTF test 60 and development 28,
InterCode-CTF 78, INSAT (Securinets club repos) 64. All three sets have now been read while
designing the gates, so **they are development data**. A generalisation claim needs the unopened
repos (Friendly-CTF-2025, Friendly-CTF-2026, Securinets-Quals-CTF-2025-Public).

## Order of work

1. **Read**: type each file; collect facts from the challenge text (flag wrapper, quoted key,
   stated password, call arguments).
2. **Cheap look**: plain strings, metadata, encodings.
3. **Open**: archives, disk images, captures, embedded files; every new file goes back to step 1.
4. **Domain gate** (table below).
5. **Verify**: an answer is reported as likely only if it follows from the data (flag shape after
   decryption, a source comparison, an evaluated listing). Stand-ins such as `{????}` are rejected.
6. **Stop and say so**: what was tried and what is left.

## Gates, tool types and names

| Gate | Cue | Tools | Verify |
|---|---|---|---|
| Plain and encoded text | any file | `strings`, built-in decoders, `builtin_classic`, `builtin_bytepipe`, zero-width/whitespace | known flag prefix |
| Challenge wording (`gates.py`) | only a description; base named in the text | base conversion, base64 literal | only when there are no other files |
| Source checker (`gates.py`) | Java/JS/C/Python with a comparison | per-character rebuild, constant arrays, XOR constant, layered literals | printable result |
| Quoted key / scrambled blocks / a-p nibbles (`gates.py`) | key in quotes; "block/scrambled"; a-p ciphertext with an `ascii_lowercase[:16]` script | Vigenere, block permutations, z3 | flag shape, or a unique z3 solution |
| Assembly (`gates.py`, `run_script.py`) | x86 dump with `<+N>`; AArch64 `.S` | built-in x86 evaluator; `aarch64-linux-gnu-gcc` + `qemu-aarch64` (`--run`) | unknown instruction stops the gate |
| More readings by file type (`extragates.py`) | text, unknown data, pcap, WAV, PNG, JPEG | decoders, substitution, XOR header, USB input, hidden bytes | flag shape |
| Textbook crypto (`cryptogates.py`) | numbers, hex blobs, literals next to source | RSA family, discrete log (Pohlig-Hellman), AES with keys from source, CTR reuse, small-key meet-in-the-middle, XOR with known flag start, substitution table, bit majority, Legendre bits | plaintext has flag shape |
| Script run (`run_script.py`, `--run`) | `.py` / `.sh` beside data | harness: hooks `input`/`exec`, repairs indent and `==`, passwords only from files or direct comparisons | output is scanned |
| Images | PNG/BMP/JPEG | `zsteg -a`, bit planes, `tesseract`, `zbarimg`, `exiftool`, `steghide`, `pngfix` | flag shape |
| Audio / video | WAV/MP3/MP4 | DTMF, Morse, spectrogram, `sstv`, `ffmpeg` | flag shape |
| Captures | pcap/pcapng | `tshark` (summary, DNS, ICMP, HTTP), `tcpflow` | flag shape |
| Disks and containers | file system, archive | `tsk_recover`, `fls`, `icat`, `mmls`, 7z/unzip, `foremost`, RAID 5 rebuild | recursion |
| Programs | ELF/PE | `diec`, `rizin`, `ghidra`, `capa`, `angr_find.py`, gdb (`--run`) | success message or compare |
| Puzzles | `.circ`, grids, path data | circuit solver, QR grid, path drawing | circuit satisfies all LEDs |

## Deliberately not covered

- Password cracking against hashes or encrypted archives (student default; owner question open).
- Remote services (`nc`, web). Offline edition.
- Symbol-glyph ciphers (needs a learned classifier).
- Problems needing a new idea (custom maths, behaviour puzzles): Professional reasoning loop.

## Research behind the design

### Read in part (2026-12-16)

- **EnIGMA** (arXiv 2409.16165), appendix Tables 3, 11, 12, 13. On 4 benchmarks with Claude 3.5
  Sonnet: full agent 29.5% pass@1; without interactive tools 27.4; without summarizer 28.2;
  **without demonstrations 23.3** (the largest drop). InterCode-CTF alone: 67.0. NYU CTF alone:
  13.5. 63.1% of runs ended at the cost limit. Lesson taken here (inference, not the paper's claim):
  knowing the procedure for a problem type matters more than the interface, which is what a gate
  table encodes.
- **ljagiello/ctf-skills** (GitHub, MIT; community technique notes): `ctf-crypto/SKILL.md` summary,
  headings of `ctf-crypto/prng.md` and `ctf-forensics/stego-image.md`. Community write-ups, not
  verified research.
- **JohnHammond/katana** (GitHub): list of solver unit names only. Last push 2024-03.

- **"When Skills Don't Help"** (arXiv 2605.20023, HTML, read by a subagent): attaching procedure
  documents to a tool-grounded agent gave +8.9 points over 15 challenges, not significant (p=0.71).
  This qualifies the EnIGMA lesson above: the evidence that written procedures help is mixed.
- **CrackMeBench** (arXiv 2605.10597, results text): failure labels include "identified check
  without inversion". Lesson (inference): the reverse-engineering gate needs a step that inverts a
  located check (z3), not only one that finds it.
- **jvdsn/crypto-attacks** (GitHub, MIT): file list of attacks (lattice, LCG, Mersenne Twister, ECC,
  GCM, padding oracle and others). Candidate source for more `cryptogates.py` attacks, with attribution.

### Built from that reading (2026-12-16; own code, ideas from the sources above)

Tested on made-up samples in the image (15 of 15), not yet measured on the benchmarks.

| Gate | Where |
|---|---|
| Common modulus, Wiener, ECDSA repeated nonce | `cryptogates.py` |
| Mersenne Twister state, LCG parameters and seed, small or time-like `random.seed` | `cryptogates.py` |
| Per-character equations in a check, inverted with z3 | `gates.py` |
| base58, base85, DNA, Polybius, phone keypad, brainfuck, Ook | `extragates.py` |
| Substitution cipher (trigram hill climbing) | `extragates.py` |
| XOR key from a known file header | `extragates.py` |
| USB keyboard typed out, mouse movement drawn | `extragates.py` |
| Lowest bit of WAV samples; PNG palette; JPEG tables and thumbnail | `extragates.py` |

`invert.py` also runs a whole check function (Java, C, JavaScript, Python) with the password as
z3 unknowns, so loops, permutations, bit shuffles and table lookups are inverted (6 of 6 made-up
checkers). It reads source only, not compiled programs, and gives up on anything it does not
understand: classes with state, pointer arithmetic, loop bounds that depend on the input.

`checkfn.py` adds two real analysers for what the interpreter cannot read: C and C++ are compiled
(never started) and angr executes only the check function (pointers, structs, library calls); Java
goes to JBMC 6.11.0 with a generated harness (objects and fields). Made-up samples: 3 of 4; JBMC ran
out of memory on an 11-character StringBuilder check, which the interpreter now handles.

Many-time pad (one key over several messages) is solved in `cryptogates.py` from letter statistics
and the known flag start; it needs several messages and English-like text.

Still not covered: lattice attacks and others that need SageMath.

### Tried and left out

- Ciphey 0.12.0 (bee-san, MIT), tested 2026-12-16 offline with a prepared config: single base64 and
  hex decoded; base64 twice and two other layered samples failed; without a crib it reported
  unreadable text as plaintext. Without a config file it loops on setup questions.

### Leads only (search result level, not read)

- Blackboard systems (Erman et al. 1980; Nii 1986): a shared fact store between knowledge sources.
  Built 2026-12-16 (`facts.rs`): stated passwords and keys, named numbers, long hex values
  and the flag format are recorded from every text and step output, written to `ctfa-facts.txt` for
  the gate scripts, and a gate that ran before a fact appeared runs once more. It records text only;
  it has no typed links between facts and nothing is guessed.
- Jakobsen, Cryptologia 19 (1995), substitution ciphers.
- Ciphey / Ares (bee-san, MIT): automatic decoding with a plaintext checker.
- NYU CTF Bench (arXiv 2406.05590): results section seen, per-category table not reliably extracted.

## Order of work: two stages (2026-12-16)

`category.rs` reads the category from the files and description (`--category` overrides). Slow steps
of other categories (maths attacks on reverse and forensics; angr, JBMC and Ghidra on crypto and
forensics) run only if the first pass finds no likely flag. Maths attacks also need signs of
cryptography in the file, skip a repeat on identical material (no limit on runs), and the many-time pad needs three
ciphertexts in one file (60 s).
