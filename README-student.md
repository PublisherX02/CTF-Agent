# ctfa-student: a helper for CTF challenges

A menu program for challenges that start from a file. It asks questions, builds the command for
the tool you pick, runs it, and explains the output. There is **no AI** in it, **no network code**
and no shell: it launches a fixed list of analysis programs on files on this computer.

## Use it only where it is allowed

Many competitions ban automated help or set their own rules about tools. Read your event's rules
first. This program does not open links, connect to servers or attack anything. It also does not
guess passwords or write exploits.

## Run it

Easiest and safest is the Kali container (all tools installed, no network):

    docker run -it --rm --network none --read-only --tmpfs /tmp \
      -v "$PWD/challenge:/challenge:ro" -v ctfa-work:/home/student/work ctfa-student:kali ctfa-student

Without Docker, `ctfa-student` runs on Linux with whichever tools are installed. A tool that is
missing is reported with the command to install it. Inside a virtual machine is recommended.

## What it does

| Menu item | What happens |
|---|---|
| Solve a challenge automatically | Tries the methods that fit the file, follows the files they produce, and writes up how a flag was found |
| Look at a file | Automatic first checks: file type, readable text, data after the end of a picture, embedded files, encoded strings, links |
| Toolbox | Crypto, reverse engineering, forensics and hidden data, organised by job, with the questions asked for you |
| Practice | 94 made-up problems (18 to get started, 14 tool lessons, 12 methods from research papers, 20 easy, 20 medium, 10 hard) in a terminal inside the program |
| Check what is installed | Which outside tools and Python modules are present |
| How to play | A short tutorial, including what the program does not do |

Command line: `ctfa-student triage FILE`, `decode TEXT`, `auto FILE`, `pngfix FILE`, `audio FILE`,
`media FILE`, `watch`,
`tools`, `selftest`. Your original files are never changed: tools work on read-only copies in
`ctfa-work/inputs/`, and every run is recorded in `ctfa-work/session.jsonl`.

## Limits you should know

- With `bubblewrap` installed, every tool runs in a sandbox: no network, no view of your files, and
  it can write only to the output folder. Without it, the tools run normally and can reach what you
  can, so install it.
- A tool that writes more than 2 GB in one run, or leaves less than 512 MB of disk free, is stopped.
  This ends decompression bombs.
- `--run` starts the challenge's programs only inside that sandbox, and refuses without it. The one
  exception is a container with no network, which is then the sandbox: challenge code sees everything
  in the container, so mount your challenge folder read-only.
- **Links and servers are leads, not results.** When a file names a link (a video, a page) or a
  server (`nc host port`), the search lists it and tells you where it was found. You open it
  yourself.
- **It follows common layered tricks only.** Nested or hidden files, encodings, metadata, deleted
  files, tones. It does not solve custom ciphers or puzzles that need creativity, and it says so
  when it finds nothing.
- **Tool commands are checked in the container.** `ctfa-student selftest` runs every tool on made-up
  challenges and reports which ones work on your machine. A tool marked "verified" passed that test.

## Check what you downloaded

`SHA256SUMS` lists the checksum of every file in this folder: `sha256sum -c SHA256SUMS`.
