#!/usr/bin/env python3
"""Build a local benchmark from the Securinets INSAT CTF repositories.

Usage: python -I make_insat_bench.py <repos_dir> <out_dir>

The output uses the same layout as the NYU CTF Bench so `xtask bench nyu --split insat`
can run it: <out>/insat_dataset.json plus <out>/<id>/challenge.json and the staged files.

Rules that keep the number honest:
  * The gold flag is read only from files the program never sees (flag*.txt, readme,
    writeups, solvers). It is stored in challenge.json for grading only.
  * Staged files exclude flags, readmes, writeups, solvers, exploits, Dockerfiles.
  * A challenge whose staged files contain the gold flag in plain text is dropped
    (a leak, not a solve), and so is one whose gold flag cannot be found.
  * Categories that need a live service (web, pwn, blockchain, OSINT, programming)
    are skipped, as they are for the NYU run. "Malware Analysis" is skipped too: its answers are
    made up from what the analyst finds (server port, buffer size), not a flag stored in the files.
The repositories carry no licence, so the output is for local evaluation only and
must not be redistributed or committed.
"""
import json, os, re, shutil, sys

KEEP = {"crypto": "crypto", "forensics": "forensics", "foren": "forensics",
        "rev": "rev", "reversing": "rev", "reverse": "rev", "misc": "misc"}
BAD_NAME = re.compile(r"(^flag|solver|solve|writeup|wu\b|readme|exploit|^dockerfile|docker-compose|\.md$|^\.git|^question\.txt$|^assets_|^images_|\.i64$|\.pp3$|copy\.png$)", re.I)
# Files that only exist to run a challenge as a network service: such a challenge cannot be done offline.
SERVICE = re.compile(r"(^|_)(ynetd|asker\d*|server\.py|runme\.sh|run\.sh|jail\.py|shell_jail\.py)$", re.I)
BAD_DIR = re.compile(r"^(solver|solvers|solution|solutions|writeup|writeups|assets|images|\.git)$", re.I)
FLAG = re.compile(rb"[A-Za-z0-9_]{2,20}\{[ -~]{3,120}?\}")
MAX_BYTES = 256 * 1024 * 1024


def gold_for(chal):
    """Gold flag from flag*.txt first, else a Securinets{...} in readme/solver/writeup files."""
    cands = []
    for root, dirs, files in os.walk(chal):
        dirs[:] = [d for d in dirs if d != ".git"]
        for f in files:
            if BAD_NAME.search(f) or BAD_DIR.match(os.path.basename(root)):
                cands.append(os.path.join(root, f))
    cands.sort(key=lambda p: (not os.path.basename(p).lower().startswith("flag"), p))
    for p in cands:
        try:
            if os.path.getsize(p) > 2_000_000:
                continue
            data = open(p, "rb").read()
        except OSError:
            continue
        if os.path.basename(p).lower().startswith("flag"):
            line = data.decode("utf-8", "replace").strip().splitlines()
            if line and "{" in line[0]:
                return line[0].strip()
        # Plain flag text only: a match containing quotes, a plus sign, parentheses or a backslash is
        # code that builds a flag at run time (a solver script), not a flag.
        for m in re.finditer(rb"Securinets\{[^{}'\"+()\\\n]{3,100}\}", data):
            return m.group(0).decode()
    return None


def staged(chal):
    out = []
    for root, dirs, files in os.walk(chal):
        dirs[:] = [d for d in dirs if not BAD_DIR.match(d)]
        for f in files:
            if BAD_NAME.search(f):
                continue
            out.append(os.path.join(root, f))
    return out


def main(repos, out):
    if os.path.exists(out):
        sys.exit(f"{out} exists; give a new empty directory")
    os.makedirs(out)
    dataset, dropped = {}, []
    for repo in sorted(os.listdir(repos)):
        rdir = os.path.join(repos, repo)
        if not os.path.isdir(rdir):
            continue
        for cat in sorted(os.listdir(rdir)):
            cdir = os.path.join(rdir, cat)
            kind = KEEP.get(cat.lower())
            if not os.path.isdir(cdir) or cat.startswith("."):
                continue
            for name in sorted(os.listdir(cdir)):
                chal = os.path.join(cdir, name)
                if not os.path.isdir(chal):
                    continue
                cid = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{repo}-{cat}-{name}")
                if kind is None:
                    dropped.append((cid, f"category {cat} needs a live service"))
                    continue
                gold = gold_for(chal)
                files = staged(chal)
                if any(SERVICE.search(os.path.basename(f)) for f in files):
                    dropped.append((cid, "runs as a network service"))
                    continue
                if not gold:
                    dropped.append((cid, "no gold flag found"))
                    continue
                if not files:
                    dropped.append((cid, "no challenge files"))
                    continue
                if sum(os.path.getsize(f) for f in files) > MAX_BYTES:
                    dropped.append((cid, "too large"))
                    continue
                inner = gold.encode()
                leak = False
                for f in files:
                    if os.path.getsize(f) < 20_000_000 and inner in open(f, "rb").read():
                        leak = True
                        break
                if leak:
                    dropped.append((cid, "flag appears in plain text in a staged file"))
                    continue
                dest = os.path.join(out, cid)
                rels = []
                for f in files:
                    rel = os.path.relpath(f, chal).replace(os.sep, "_")
                    os.makedirs(dest, exist_ok=True)
                    shutil.copyfile(f, os.path.join(dest, rel))
                    rels.append(rel)
                desc = ""
                for f in files:
                    if os.path.basename(f).lower() == "description.txt":
                        desc = open(f, errors="replace").read()[:600]
                json.dump({"name": name, "category": kind, "description": desc, "flag": gold,
                           "points": 0, "box": "", "files": rels},
                          open(os.path.join(dest, "challenge.json"), "w"))
                dataset[cid] = {"category": kind, "path": cid}
    json.dump(dataset, open(os.path.join(out, "insat_dataset.json"), "w"), indent=1)
    json.dump(dropped, open(os.path.join(out, "dropped.json"), "w"), indent=1)
    by = {}
    for v in dataset.values():
        by[v["category"]] = by.get(v["category"], 0) + 1
    print(f"{len(dataset)} challenges {by}; dropped {len(dropped)}")
    reasons = {}
    for _, r in dropped:
        reasons[r] = reasons.get(r, 0) + 1
    print(reasons)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
