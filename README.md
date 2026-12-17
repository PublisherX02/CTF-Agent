# CTF Agent

A Capture-The-Flag helper and analysis system written in Rust. It is the software side of a master's
degree project.

> **Use it only on challenges, files and systems that you own or are authorised to test.**
> Many competitions ban automated help. Read your event's rules first: using automatic solving can
> get you disqualified.

![Main menu](docs/img/main-menu.png)

## Two editions, one workspace

| Edition | What it is | State |
|---|---|---|
| **Student** (`ctfa-student`) | No AI. Offline, menu driven, rule-based triage and automatic solving | What the release contains |
| **Professional** (`ctf-agent`) | Signed scope manifest, proof of control, AI reasoning loop | In development, not released |

Everything below is about the student edition.

## System requirements

| | Minimum (the app and practice) | Recommended (every tool) |
|---|---|---|
| **System** | 64-bit Intel/AMD Linux with glibc 2.34 or newer (Ubuntu 22.04, Debian 12), or WSL 2 | Ubuntu 24.04, natively or in WSL 2 |
| **Python** | 3.10 | 3.12 |
| **Processor** | 2 cores | 4 cores or more |
| **Memory** | 2 GB | 8 GB |
| **Free disk** | 1 GB | 15 GB |
| **Terminal** | 80 × 24 characters | 100 × 40 or larger |
| **Sandbox** | none (tools then run with your own access) | `bubblewrap`, needed for `--run` |
| **Network** | only to install | only to install |

- ARM processors and macOS are not supported. On Windows, use WSL 2.
- The one-command installer needs `apt`, and `sudo` when it installs tools.
- Ghidra and the symbolic solver (angr) are what need the memory. With less, they are slow or stop.
- The disk and system figures come from builds and installs. The processor, memory and terminal
  figures are recommendations, not measured limits.

## Install with one command

On 64-bit Ubuntu 24.04, Kali, Debian or WSL:

```bash
wget -qO install-ctfa.sh https://github.com/PublisherX02/CTF-Agent/releases/latest/download/install-ctfa.sh && bash install-ctfa.sh
```

Then start it with `ctfa`. If `ctfa` is not found, run `~/.local/bin/ctfa`.

The installer asks before it does anything, installs only what is missing, and reports what it
could not install. It carries the app inside it and downloads the outside tools from their own
sources.

| Option | Effect |
|---|---|
| `--yes` | Do not ask |
| `--no-tools` | Only the app and its Python libraries |

A full install with every tool needs several GB (the Kali image with all of them is 7.8 GB). The app
and its Python libraries take about 680 MB, or 24 MB without the optional libraries.

Where the system's packages lack a tool, the installer downloads it from its makers and checks the
file against a fixed fingerprint. On Ubuntu 24.04 this gives every tool the app can use. It takes
30 minutes or more and uses several GB. Kali and older releases have not been tested.

The release also has the Python wheel on its own, for `pip install` without any outside tools.

## What it offers

| Menu | What happens |
|---|---|
| Solve a challenge automatically | Tries the methods that fit the file and shows why each one runs |
| Look at a file | First checks: type, readable text, hidden extras, encoded strings |
| Toolbox | Crypto, reverse engineering, forensics and hidden data, organised by job. Pick a tool, fill in the target and options, and it builds and runs the command |
| Practice | 94 original problems: 18 to get started, 14 tool lessons, 12 methods from research papers, 20 easy, 20 medium, 10 hard |
| How to play | A short tutorial, including what the app does not do |

It also has a PNG checker and repairer, a phone-tone and Morse reader, and an MP3/MP4 metadata
explorer. `ctfa watch` shows the live log in a second window.

![Toolbox](docs/img/toolbox.png)

### Practice

You work in a terminal inside the app. **Get started** says what to type, what to look for and why. On **easy**, a companion shows each command and explains it.
On **medium**, it gives hints when you ask. On **hard**, you are on your own.

![Easy practice](docs/img/practice-easy.png)

## What it does not do

- It does not open links, connect to servers or attack anything.
- It does not guess passwords or write exploits.
- It does not invent a solution to a puzzle it has no method for, and says so when it finds nothing.
- Hard challenges can take a very long time, or not be solved at all.

It runs programs from a challenge only if you ask it to. Do this inside a virtual machine or
container.

## Build from source

```bash
cargo test -p ctfa-core -p ctfa-student -p ctfa-xtask
pip install maturin && maturin build --release -o dist    # on Linux
sh packaging/make_installer.sh                            # makes dist/install-ctfa.sh
docker build -f docker/Dockerfile.kali -t ctfa-student:kali .   # every tool, for testing
```

More detail: [README-student.md](README-student.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/GATES.md](docs/GATES.md), [docs/FORENSICS.md](docs/FORENSICS.md).

## Licence and responsibility

Copyright (c) 2026 Mohamed Mouelhi. All rights reserved.

No licence to copy, redistribute or sell this software is granted by this repository. The program
shows its user agreement at every start and runs only if you accept it. It comes with no warranty,
and you are responsible for how you use it. The outside tools keep their own licences.
