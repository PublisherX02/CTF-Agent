#!/usr/bin/env python3
"""Second set of gates, chosen by file type. Reads files; the only program it starts is the text reader (tesseract); no network. Raw machine
code is run in a CPU emulator, which has no access to this computer.

Usage: python3 -I extragates.py <abs target file>

  text      decoders (base58/85, Polybius, DNA, phone keypad, brainfuck, Ook) and a
            substitution cipher solver
  unknown   XOR key recovered from the header a file type must start with
  pcap      USB keyboard reports typed out, mouse movement drawn
  wav       lowest bit of each sample
  png/jpeg  palette and quantisation-table bytes, embedded thumbnail, encoded text read by OCR
  code      boot sectors and machine code written as numbers, run in an emulator

Ideas from community notes (ljagiello/ctf-skills, Katana, lantern); the code is our own.
"""
import base64, binascii, collections, itertools, math, os, random, re, signal, struct, subprocess, sys, zlib
import urllib.parse

FLAG = re.compile(rb"(?i:picoCTF|Securinets|flag|CTF|[A-Za-z0-9_]{0,12}CTF)\{[ -~]{3,200}?\}")
FOUND = set()


def check(data, why):
    if isinstance(data, str):
        data = data.encode("latin-1", "replace")
    for m in FLAG.finditer(data):
        s = m.group(0)
        if s not in FOUND and s[s.index(b"{") + 1:-1].strip(b"?*.x"):
            FOUND.add(s)
            print(f"GATE-FLAG: {s.decode('latin1')}  ({why})")
            sys.stdout.flush()
    return bool(FOUND)


def stem(path):
    return os.path.splitext(os.path.basename(path))[0][:40]


def save(name, data, why):
    with open(name, "wb") as f:
        f.write(data)
    print(f"GATE-NOTE: {why}: saved {name}")


# ---- text decoders -------------------------------------------------------------------------
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def brainfuck(code, steps=3_000_000):
    stack, jump = [], {}
    for i, c in enumerate(code):
        if c == "[":
            stack.append(i)
        elif c == "]":
            if not stack:
                return b""
            j = stack.pop()
            jump[i], jump[j] = j, i
    tape, p, i, out = [0] * 30000, 0, 0, bytearray()
    while i < len(code) and steps and len(out) < 10000:
        c, steps = code[i], steps - 1
        if c == ">":
            p = (p + 1) % 30000
        elif c == "<":
            p = (p - 1) % 30000
        elif c == "+":
            tape[p] = (tape[p] + 1) & 255
        elif c == "-":
            tape[p] = (tape[p] - 1) & 255
        elif c == ".":
            out.append(tape[p])
        elif (c == "[" and not tape[p]) or (c == "]" and tape[p]):
            i = jump[i]
        i += 1
    return bytes(out)


OOK = {".?": ">", "?.": "<", "..": "+", "!!": "-", "!.": ".", ".!": ",", "!?": "[", "?!": "]"}
KEYPAD = {"2": "abc", "3": "def", "4": "ghi", "5": "jkl", "6": "mno", "7": "pqrs", "8": "tuv", "9": "wxyz", "0": " "}


def decoders(text):
    s = text.strip()
    if not s or len(s) > 200_000:
        return
    packed = re.sub(r"\s", "", s)
    if 8 <= len(packed) <= 4000 and all(c in B58 for c in packed):
        check(b58(packed), "base58")
    for f, name in ((base64.b85decode, "base85"), (base64.a85decode, "ascii85")):
        try:
            check(f(packed), name)
        except (ValueError, binascii.Error, OverflowError):
            pass
    if re.fullmatch(r"[ACGTacgt]{16,}", packed) and len(packed) % 4 == 0:
        for order in ("ACGT", "ACTG", "AGCT", "TGCA"):
            v = [order.index(c) for c in packed.upper()]
            check(bytes(v[i] * 64 + v[i + 1] * 16 + v[i + 2] * 4 + v[i + 3] for i in range(0, len(v), 4)), "DNA, two bits a letter")
    if re.fullmatch(r"[1-5]{2}(?:[\s,.-]*[1-5]{2}){4,}", s):
        d = re.sub(r"[^1-5]", "", s)
        square = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
        plain = "".join(square[(int(d[i]) - 1) * 5 + int(d[i + 1]) - 1] for i in range(0, len(d), 2))
        print(f"GATE-NOTE: Polybius square reads: {plain[:200]}")
    if re.fullmatch(r"(?:(?:2{1,3}|3{1,3}|4{1,3}|5{1,3}|6{1,3}|7{1,4}|8{1,3}|9{1,4}|0)[\s-]+){4,}\d*", s + " "):
        groups = [t for t in re.split(r"[\s-]+", s) if t and len(set(t)) == 1 and t[0] in KEYPAD]
        plain = "".join(KEYPAD[t[0]][(len(t) - 1) % len(KEYPAD[t[0]])] for t in groups)
        print(f"GATE-NOTE: phone keypad reads: {plain[:200]}")
        check(plain, "phone keypad")
    ook = re.findall(r"Ook([.?!])", s)
    if len(ook) >= 16:
        pairs = ["".join(ook[i:i + 2]) for i in range(0, len(ook) - 1, 2)]
        check(brainfuck("".join(OOK.get(p, "") for p in pairs)), "Ook program")
    if len(s) >= 30 and s.count("+") > 5 and "." in s and sum(c in "+-<>[]., \n\r\t" for c in s) > 0.98 * len(s):
        check(brainfuck("".join(c for c in s if c in "+-<>[].")), "brainfuck program")


# ---- substitution cipher -------------------------------------------------------------------
def english_model():
    """Letter trigram statistics from the documentation built into Python itself."""
    import argparse, collections, email, json, logging, pydoc_data.topics, subprocess, textwrap, unittest  # noqa: E401

    corpus = " ".join(pydoc_data.topics.topics.values())
    for mod in (argparse, collections, email, json, logging, subprocess, textwrap, unittest):
        corpus += " ".join(v.__doc__ for v in vars(mod).values() if isinstance(getattr(v, "__doc__", None), str))
    letters = re.sub(r"[^a-z]+", " ", corpus.lower())
    counts = collections.Counter(letters[i:i + 3] for i in range(len(letters) - 2))
    total = sum(counts.values())
    return {k: math.log(v / total) for k, v in counts.items()}, math.log(0.1 / total)


def substitution(text):
    letters = [c for c in text.lower() if "a" <= c <= "z"]
    if not 60 <= len(letters) <= 20000 or len(set(letters)) < 14 or " " not in text:
        return
    ic = sum(letters.count(c) * (letters.count(c) - 1) for c in set(letters)) / (len(letters) * (len(letters) - 1))
    if not 0.055 <= ic <= 0.085:
        return
    common = sum(w in {"the", "and", "of", "to", "is", "in"} for w in text.lower().split())
    if common >= 3:
        return  # already readable
    model, floor = english_model()
    clean = re.sub(r"[^a-z]+", " ", text.lower())[:3000]
    abc = "abcdefghijklmnopqrstuvwxyz"
    # A token like xxxxXXX{...} fixes the letters of a known flag word.
    cribs = [{}]
    for tok in re.findall(r"\b([A-Za-z]{3,12})\{", text):
        for word in ("picoctf", "securinets", "flag", "ctf"):
            if len(tok) != len(word):
                continue
            m = {}
            if all(m.setdefault(c, p) == p for c, p in zip(tok.lower(), word)) and len(set(m.values())) == len(m):
                cribs.insert(0, m)

    def score(key):
        p = clean.translate(str.maketrans(abc, "".join(key)))
        return sum(model.get(p[i:i + 3], floor) for i in range(len(p) - 2))

    rng = random.Random(1)
    by_freq = sorted(abc, key=lambda c: -clean.count(c))
    for fixed in cribs[:2]:
        best_key, best = None, -1e18
        for restart in range(6):
            key = [None] * 26
            for c, p in fixed.items():
                key[abc.index(c)] = p
            rest = [p for p in "etaoinshrdlcumwfgypbvkjxqz" if p not in fixed.values()]
            if restart:
                rng.shuffle(rest)
            for c in by_freq:
                if key[abc.index(c)] is None:
                    key[abc.index(c)] = rest.pop(0)
            free = [i for i in range(26) if abc[i] not in fixed]
            s = score(key)
            improved = True
            while improved:
                improved = False
                for i in free:
                    for j in free:
                        if i < j:
                            key[i], key[j] = key[j], key[i]
                            t = score(key)
                            if t > s:
                                s, improved = t, True
                            else:
                                key[i], key[j] = key[j], key[i]
            if s > best:
                best, best_key = s, list(key)
        table = str.maketrans(abc + abc.upper(), "".join(best_key) + "".join(best_key).upper())
        plain = text.translate(table)
        if sum(w in {"the", "and", "of", "to", "is", "in", "a"} for w in plain.lower().split()) >= 3:
            print(f"GATE-NOTE: substitution cipher reads: {' '.join(plain.split())[:250]}")
            if check(plain, "substitution cipher solved by letter statistics"):
                return


# ---- XOR key from a known file header ------------------------------------------------------
HEADERS = [
    ("png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", b"IEND"),
    ("zip", b"PK\x03\x04\x14\x00", b"PK\x05\x06"),
    ("pdf", b"%PDF-1.", b"%%EOF"),
    ("jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01", b"\xff\xd9"),
    ("elf", b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00", b".text"),
]


def xor_header(path, data):
    if len(data) < 64 or len(data) > 8_000_000:
        return
    for ext, head, proof in HEADERS:
        stream = bytes(a ^ b for a, b in zip(data, head))
        for n in range(1, len(head)):
            if all(stream[i] == stream[i % n] for i in range(len(head))):
                key = stream[:n]
                if not any(key):
                    return
                plain = bytes(c ^ key[i % n] for i, c in enumerate(data))
                if proof in plain:
                    save(f"xor-recovered-{stem(path)}.{ext}", plain, f"XOR with a {n}-byte key found from the {ext} header")
                    check(plain, "XOR key from the file header")
                    return
                break


# ---- USB captures --------------------------------------------------------------------------
def packets(data):
    """(link type, packet bytes) from pcap or pcapng."""
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        e = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        link = struct.unpack_from(e + "I", data, 20)[0]
        i = 24
        while i + 16 <= len(data):
            n = struct.unpack_from(e + "I", data, i + 8)[0]
            yield link, data[i + 16:i + 16 + n]
            i += 16 + n
    elif magic == b"\x0a\x0d\x0d\x0a":
        i, e, links = 0, "<", []
        while i + 12 <= len(data):
            kind = data[i:i + 4]
            if kind == b"\x0a\x0d\x0d\x0a":
                e = "<" if data[i + 8:i + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                links = []
            n = struct.unpack_from(e + "I", data, i + 4)[0]
            if n < 12:
                return
            t = struct.unpack_from(e + "I", data, i)[0]
            if t == 1:
                links.append(struct.unpack_from(e + "H", data, i + 8)[0])
            elif t == 6 and links:
                iface, cap = struct.unpack_from(e + "I", data, i + 8)[0], struct.unpack_from(e + "I", data, i + 20)[0]
                yield links[iface % len(links)], data[i + 28:i + 28 + cap]
            i += n


def usb_reports(data):
    out = {}
    for link, p in packets(data):
        if link == 249 and len(p) > 27:  # USBPcap
            h = struct.unpack_from("<H", p, 0)[0]
            dev, ep, body = struct.unpack_from("<H", p, 19)[0], p[21], p[h:]
        elif link in (189, 220) and len(p) > 48:  # Linux usbmon
            h = 64 if link == 220 else 48
            ep, dev, body = p[10], p[11], p[h:]
        else:
            continue
        if ep & 0x80 and 3 <= len(body) <= 16:
            out.setdefault((dev, ep), []).append(body)
    return out


PLAIN = "abcdefghijklmnopqrstuvwxyz1234567890"
SHIFTED = "ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()"
OTHER = {40: ("\n", "\n"), 44: (" ", " "), 43: ("\t", "\t"), 45: ("-", "_"), 46: ("=", "+"), 47: ("[", "{"), 48: ("]", "}"),
         49: ("\\", "|"), 51: (";", ":"), 52: ("'", '"'), 53: ("`", "~"), 54: (",", "<"), 55: (".", ">"), 56: ("/", "?")}


def typed(reports):
    text, cursor, held, caps = [], 0, set(), False
    for r in reports:
        if len(r) != 8:
            continue
        shift = bool(r[0] & 0x22)
        keys = [k for k in r[2:] if k]
        for k in keys:
            if k in held:
                continue
            if 4 <= k <= 39:
                upper = shift ^ (caps and k < 30)
                ch = (SHIFTED if upper else PLAIN)[k - 4]
            elif k in OTHER:
                ch = OTHER[k][shift]
            else:
                if k == 42 and cursor:
                    del text[cursor - 1]
                    cursor -= 1
                elif k == 80:
                    cursor = max(0, cursor - 1)
                elif k == 79:
                    cursor = min(len(text), cursor + 1)
                elif k == 57:
                    caps = not caps
                continue
            text.insert(cursor, ch)
            cursor += 1
        held = set(keys)
    return "".join(text)


def draw_mouse(path, reports):
    from PIL import Image, ImageDraw

    pts, x, y = [], 0, 0
    for r in reports:
        if len(r) < 3:
            continue
        dx, dy = struct.unpack_from("bb", r, 1)
        x, y = x + dx, y + dy
        pts.append((x, y, r[0] & 7))
    if len(pts) < 20:
        return
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    w, h = max(xs) - min(xs) + 40, max(ys) - min(ys) + 40
    if not (40 < w < 8000 and 40 < h < 8000):
        return
    for button in sorted({p[2] for p in pts} - {0}) or [0]:
        im = Image.new("L", (w, h), 255)
        d = ImageDraw.Draw(im)
        for a, b in zip(pts, pts[1:]):
            if button == 0 or b[2] == button:
                d.line([(a[0] - min(xs) + 20, a[1] - min(ys) + 20), (b[0] - min(xs) + 20, b[1] - min(ys) + 20)], fill=0, width=3)
        name = f"drawing_mouse_{stem(path)}_{button}.png"
        im.save(name)
        print(f"GATE-NOTE: drew the mouse movement as {name}")


def usb(path, data):
    for (dev, ep), reports in usb_reports(data).items():
        eight = [r for r in reports if len(r) == 8 and r[1] == 0]
        if len(eight) > 4 and len(eight) > 0.8 * len(reports):
            text = typed(eight)
            if text:
                print(f"GATE-NOTE: typed on USB keyboard {dev}: {text[:300]!r}")
                check(text, "keystrokes from a USB capture")
                save(f"usb-typed-{dev}.txt", text.encode(), "keystrokes")
        elif len(reports) > 20:
            draw_mouse(path, reports)


# ---- audio and image containers ------------------------------------------------------------
def bits_to_bytes(bits, msb_first=True):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        chunk = bits[i:i + 8] if msb_first else bits[i:i + 8][::-1]
        v = 0
        for b in chunk:
            v = v * 2 + b
        out.append(v)
    return bytes(out)


def hidden_bytes(path, raw, why):
    check(raw, why)
    for magic, ext in ((b"PK\x03\x04", "zip"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpg")):
        i = raw.find(magic)
        if 0 <= i <= 64:
            save(f"hidden-{stem(path)}.{ext}", raw[i:], why)


def wav_lsb(path, data):
    i = data.find(b"data")
    f = data.find(b"fmt ")
    if i < 0 or f < 0:
        return
    width = max(1, struct.unpack_from("<H", data, f + 22)[0] // 8)
    body = data[i + 8:i + 8 + 4_000_000]
    low = [b & 1 for b in body[::width]]
    for msb in (True, False):
        hidden_bytes(path, bits_to_bytes(low, msb), "lowest bit of each audio sample")


def png_palette(path, data):
    i = data.find(b"PLTE")
    if i < 4:
        return
    n = struct.unpack_from(">I", data, i - 4)[0]
    pal = data[i + 4:i + 4 + n]
    hidden_bytes(path, pal, "palette bytes")
    for k in range(3):
        hidden_bytes(path, pal[k::3], "one colour of the palette")
    hidden_bytes(path, bits_to_bytes([b & 1 for b in pal]), "lowest bits of the palette")


def jpeg_extras(path, data):
    i, tables = 2, bytearray()
    while i + 4 <= len(data) and data[i] == 0xFF and data[i + 1] != 0xDA:
        n = struct.unpack_from(">H", data, i + 2)[0]
        seg = data[i + 4:i + 2 + n]
        if data[i + 1] == 0xDB:
            tables += seg[1:]
        elif data[i + 1] == 0xE1:
            j = seg.find(b"\xff\xd8\xff")
            if j >= 0:
                save(f"thumbnail-{stem(path)}.jpg", seg[j:], "the picture carries its own thumbnail")
        i += 2 + n
    if tables:
        hidden_bytes(path, bytes(tables), "quantisation table bytes")
        hidden_bytes(path, bits_to_bytes([b & 1 for b in tables]), "lowest bits of the quantisation tables")


# ---- raw machine code ----------------------------------------------------------------------
# Code that no operating system loads (a boot sector, or bytes printed as numbers) can still be
# run safely in a CPU emulator: it has no files, no network and no system calls to reach.
CODE_AT, STACK_AT, BOOT_AT, DONE_AT = 0x400000, 0x7f0000, 0x7c00, 0x500000
BUDGET = 5_000_000


def as_code(text):
    """The bytes a list of numbers spells, if they start like a compiled function."""
    nums = re.findall(r"(?<![\w.])(?:0x[0-9a-fA-F]{1,2}|\d{1,3})(?![\w.])|\\x[0-9a-fA-F]{2}", text)
    try:
        values = [int(n[2:], 16) if n[:2] in ("0x", "\\x") else int(n) for n in nums]
    except ValueError:
        return None
    if len(values) < 8 or any(v > 255 for v in values):
        return None
    code = bytes(values)
    for start, bits in ((b"\x55\x48\x89\xe5", 64), (b"\xf3\x0f\x1e\xfa", 64), (b"\x55\x89\xe5", 32)):
        if code.startswith(start):
            return code, bits
    return None


def show_memory(chunks, why):
    # Text pushed onto a stack often comes out back to front, so try the whole of it both ways.
    whole = b"".join(run for data in chunks for run in re.findall(rb"[ -~]{3,}", data))
    check(whole, why)
    check(whole[::-1], why + ", read backwards")
    for data in chunks:
        check(data, why)
        for run in re.findall(rb"[ -~]{6,}", data):
            print(f"GATE-NOTE: {why}: {run[:200].decode('latin1')!r}")


def run_function(code, bits):
    import unicorn as u
    from unicorn import x86_const as x
    mu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_64 if bits == 64 else u.UC_MODE_32)
    mu.mem_map(CODE_AT, 0x40000)
    mu.mem_map(DONE_AT, 0x1000)
    mu.mem_map(STACK_AT - 0x40000, 0x80000)
    mu.mem_write(CODE_AT, code)
    size = bits // 8
    mu.reg_write(x.UC_X86_REG_RSP if bits == 64 else x.UC_X86_REG_ESP, STACK_AT)
    mu.mem_write(STACK_AT, DONE_AT.to_bytes(size, "little"))
    written = {}

    def wrote(_mu, _access, address, n, value, _data):
        for i in range(n):
            written[address + i] = (value >> (8 * i)) & 0xff

    mu.hook_add(u.UC_HOOK_MEM_WRITE, wrote)
    try:
        mu.emu_start(CODE_AT, DONE_AT, timeout=20_000_000, count=BUDGET)
    except u.UcError as e:
        print(f"GATE-NOTE: the emulated code stopped early: {e}")
    value = mu.reg_read(x.UC_X86_REG_RAX if bits == 64 else x.UC_X86_REG_EAX)
    print(f"GATE-NOTE: the code is a {bits}-bit function; run in an emulator it returns {value} ({value:#x})")
    # What it built in memory, in address order, with a break wherever nothing was written.
    runs, last = [bytearray()], None
    for address in sorted(written):
        if last is not None and address != last + 1:
            runs.append(bytearray())
        runs[-1].append(written[address])
        last = address
    answer = value.to_bytes(size, "little").rstrip(b"\x00")
    show_memory([bytes(r) for r in runs] + [answer], "text built by the emulated code")


def run_boot(data, load=BOOT_AT):
    """A boot sector, a disk image that starts with one, or a later stage of one: run it and
    collect what it prints."""
    import unicorn as u
    from unicorn import x86_const as x
    mu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_16)
    mu.mem_map(0, 0x200000)
    mu.mem_write(load, data[:512])
    printed = bytearray()
    halts = [0]

    def interrupt(mu, number, _data):
        ax = mu.reg_read(x.UC_X86_REG_AX)
        ah, al = ax >> 8, ax & 0xff
        if number == 0x10 and ah == 0x0e:
            printed.append(al)
        elif number == 0x10 and ah in (0x09, 0x0a):
            printed.extend([al] * max(1, min(mu.reg_read(x.UC_X86_REG_CX), 80)))
        elif number == 0x10 and ah == 0x13:
            at = mu.reg_read(x.UC_X86_REG_ES) * 16 + mu.reg_read(x.UC_X86_REG_BP)
            printed.extend(mu.mem_read(at, min(mu.reg_read(x.UC_X86_REG_CX), 2000)))
        elif number == 0x13 and ah == 0x02:
            # Read sectors from the image into memory, as the BIOS would.
            count, cx = al, mu.reg_read(x.UC_X86_REG_CX)
            head = mu.reg_read(x.UC_X86_REG_DX) >> 8
            sector = ((cx >> 8) * 2 + head) * 18 + (cx & 0x3f) - 1
            at = mu.reg_read(x.UC_X86_REG_ES) * 16 + mu.reg_read(x.UC_X86_REG_BX)
            mu.mem_write(at, data[sector * 512:(sector + count) * 512])
            mu.reg_write(x.UC_X86_REG_AX, al)
            mu.reg_write(x.UC_X86_REG_EFLAGS, mu.reg_read(x.UC_X86_REG_EFLAGS) & ~1)
        elif number == 0x16:
            mu.reg_write(x.UC_X86_REG_AX, 0x1c0d)

    mu.hook_add(u.UC_HOOK_INTR, interrupt)
    at, steps = load, 0
    # A halt waits for an interrupt that never comes here, so carry on past it.
    while halts[0] < 64 and steps < 8:
        try:
            mu.emu_start(at, 0x1fffff, timeout=5_000_000, count=BUDGET)
        except u.UcError as e:
            print(f"GATE-NOTE: the emulated boot sector stopped: {e}")
            break
        at = mu.reg_read(x.UC_X86_REG_CS) * 16 + mu.reg_read(x.UC_X86_REG_IP)
        if mu.mem_read(at - 1, 1) == b"\xf4":
            halts[0] += 1
        else:
            steps += 1
    screen = bytes(mu.mem_read(0xb8000, 4000))[::2]
    if printed:
        check(bytes(printed), "printed by the boot sector run in an emulator")
        print(f"GATE-NOTE: the boot sector prints: {bytes(printed)[:400].decode('latin1')!r}")
    show_memory([screen.strip(b"\x00 ")], "left on the screen by the boot sector")


def small_raw_code(path, data):
    """A few kilobytes with no file header: a `.bin`, or bytes that call the BIOS screen service."""
    known = (b"\x7fELF", b"MZ", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8", b"GIF8", b"%PDF")
    named = path.lower().endswith(".bin") or b"\xcd\x10" in data
    return 16 <= len(data) <= 4096 and named and not data.startswith(known)


def emulate(path, data):
    try:
        if 512 <= len(data) <= 4 << 20 and data[510:512] == b"\x55\xaa" and data[:4] != b"\x7fELF":
            run_boot(data)
            return
        # A later boot stage has no signature; it is loaded after the first sector, and prints
        # through the BIOS. Where it expects to be is not written anywhere, so try the usual two.
        if small_raw_code(path, data):
            for load in (0x8000, 0x7e00):
                run_boot(data, load)
                if FOUND:
                    break
            return
        if len(data) < 200_000 and b"\x00" not in data:
            found = as_code(data.decode("latin-1"))
            if found:
                run_function(*found)
    except ImportError:
        print("GATE-NOTE: this looks like machine code; install the unicorn package to run it")


# ---- encoded text in a picture -------------------------------------------------------------
def read_picture(path, extra):
    try:
        done = subprocess.run(["tesseract", path, "-", "--psm", "6"] + extra, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [line.replace(" ", "") for line in done.stdout.decode("utf-8", "replace").split("\n")]


def picture_encodings(path):
    """Text reading makes single mistakes that ruin an encoding. Read the picture several ways
    and keep the combinations of lines that decode to clean text."""
    try:
        from PIL import Image, ImageFilter, ImageOps
        image = Image.open(path).convert("L")
    except Exception:
        return
    alphabet = re.compile(r"^[A-Za-z0-9+/]{8,}={0,2}$")
    if image.width * image.height > 4_000_000 or not any(alphabet.match(t) for t in read_picture(path, [])):
        return
    only = ["-c", "tessedit_char_whitelist=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=",
            "-c", "load_system_dawg=0", "-c", "load_freq_dawg=0"]
    readings = []  # for each attempt, the encoded-looking lines it saw, in order
    for scale, smooth in itertools.product((1, 2, 3, 4), (Image.LANCZOS, Image.NEAREST)):
        for blur in (0, 1):
            for border in (0, 20):
                v = image.resize((image.width * scale, image.height * scale), smooth)
                if blur:
                    v = v.filter(ImageFilter.GaussianBlur(scale * 0.6))
                if border:
                    v = ImageOps.expand(v, border, fill=v.getpixel((0, 0)))
                v.save("ctfa-ocr.png")
                lines = [t for t in read_picture("ctfa-ocr.png", only) if alphabet.match(t)]
                if lines:
                    readings.append(lines)
    if os.path.exists("ctfa-ocr.png"):
        os.remove("ctfa-ocr.png")
    if not readings:
        return
    height = max(set(map(len, readings)), key=[len(r) for r in readings].count)
    columns = [[r[i] for r in readings if len(r) == height] for i in range(height)]
    choices = [spellings(c) for c in columns]
    # A heading or caption can look like part of the code, so try each run of neighbouring lines.
    best, tries = None, 0
    for first in range(height):
        for last in range(first + 1, height + 1):
            for combination in itertools.product(*choices[first:last]):
                tries += 1
                if tries > 200000:
                    break
                joined = "".join(text for text, _ in combination).rstrip("=")
                try:
                    out = base64.b64decode(joined + "=" * (-len(joined) % 4), validate=True)
                except (binascii.Error, ValueError):
                    continue
                if all(32 <= b < 127 for b in out) and FLAG.search(out):
                    # More of the picture first, then the spelling most readings support.
                    score = (last - first, sum(s for _, s in combination) / len(combination))
                    if best is None or score > best[0]:
                        best = (score, out, first, [text for text, _ in combination])
    if not best:
        return
    _, out, first, texts = best
    # Sure only if nearly every reading saw each chosen character. A flag with one wrong letter
    # is worse than none, so anything less is shown for the person to compare with the picture.
    sure = all(
        sum(t[i] == c for t in same) >= 0.8 * len(same)
        for column, text in zip(columns[first:], texts)
        for same in [[t for t in column if len(t) == len(text)]]
        for i, c in enumerate(text)
    )
    if sure:
        check(out, "Base64 written in the picture, read several ways")
    else:
        print("GATE-NOTE: the picture holds Base64 text. Some letters are unclear, so check this against "
              f"the picture: {out.decode('latin1')!r}")


def spellings(lines):
    """The likely spellings of one line, each with how well the readings agree on it: what was
    read, and mixtures of the two commonest characters at each place where readings differ."""
    length = max(set(map(len, lines)), key=[len(t) for t in lines].count)
    same = [t for t in lines if len(t) == length]
    votes = [collections.Counter(t[i] for t in same) for i in range(length)]

    def support(text):
        return sum(votes[i][c] for i, c in enumerate(text)) / (len(same) * len(text))

    places = [[c for c, _ in v.most_common(2)] for v in votes]
    doubtful = [i for i, v in enumerate(places) if len(v) > 1]
    # The most doubtful places first, and no more of them than can all be tried.
    doubtful = sorted(doubtful, key=lambda i: -votes[i][places[i][1]])[:6]
    base = [v[0] for v in places]
    found = set(lines)
    for picks in itertools.product((0, 1), repeat=len(doubtful)):
        text = list(base)
        for i, pick in zip(doubtful, picks):
            text[i] = places[i][pick]
        found.add("".join(text))
    ranked = sorted(found, key=lambda t: (len(t) == length, support(t) if len(t) == length else 0), reverse=True)
    return [(t, support(t) if len(t) == length else 0.0) for t in ranked[:40]]


def post_forms(data):
    """Forms sent again and again: line each field up across the requests. Something hidden in them
    tends to be one character per request, or the values that differ from all the others."""
    fields = {}
    for body in re.findall(rb"\r\n\r\n([A-Za-z0-9_.\-]{1,40}=[^\x00-\x20]{0,4000})", data):
        for pair in body.split(b"&"):
            key, eq, value = pair.partition(b"=")
            if eq and len(key) <= 40:
                fields.setdefault(key, []).append(urllib.parse.unquote_to_bytes(value.replace(b"+", b" ")))
    for key, values in list(fields.items())[:40]:
        if len(values) < 8:
            continue
        distinct = len(set(values))
        print("GATE-NOTE: form field %s: %d values, %d different" % (key.decode("latin1"), len(values), distinct))
        readings = {
            "first letters": bytes(v[0] for v in values if v),
            "last letters": bytes(v[-1] for v in values if v),
            "lengths as characters": bytes(len(v) for v in values if 31 < len(v) < 127),
            "numbers as characters": bytes(int(v) for v in values if v.isdigit() and 31 < int(v) < 127),
        }
        common = max(set(values), key=values.count)
        if values.count(common) > len(values) // 2:
            readings["the values that differ"] = b"".join(v for v in values if v != common)
        for how, text in readings.items():
            check(text, "form field %s, %s" % (key.decode("latin1"), how))


def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read(64_000_000)
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, lambda *_: sys.exit(print("GATE-NOTE: stopped after 600 s")))
        signal.alarm(600)
    head = data[:4]
    if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a"):
        usb(path, data)
        post_forms(data)
    elif head == b"RIFF" and data[8:12] == b"WAVE":
        wav_lsb(path, data)
    elif head == b"\x89PNG":
        png_palette(path, data)
        picture_encodings(path)
    elif head[:2] == b"\xff\xd8":
        jpeg_extras(path, data)
    elif head != b"\x7fELF" and (
        (len(data) >= 512 and data[510:512] == b"\x55\xaa") or small_raw_code(path, data)
    ):
        emulate(path, data)
        xor_header(path, data)
    elif b"\x00" not in data[:4096] and len(data) < 500_000:
        text = data.decode("utf-8", "replace")
        if "�" not in text[:2000]:
            if os.path.basename(path) != "description.txt":
                emulate(path, data)
                decoders(text)
                substitution(text)
        else:
            xor_header(path, data)
    else:
        xor_header(path, data)


if __name__ == "__main__":
    main()
