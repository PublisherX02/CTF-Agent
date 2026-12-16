#!/usr/bin/env python3
"""Second set of gates, chosen by file type. Reads files only; starts no program; no network.

Usage: python3 -I extragates.py <abs target file>

  text      decoders (base58/85, Polybius, DNA, phone keypad, brainfuck, Ook) and a
            substitution cipher solver
  unknown   XOR key recovered from the header a file type must start with
  pcap      USB keyboard reports typed out, mouse movement drawn
  wav       lowest bit of each sample
  png/jpeg  palette and quantisation-table bytes, embedded thumbnail

Ideas from community notes (ljagiello/ctf-skills, Katana, lantern); the code is our own.
"""
import base64, binascii, math, os, random, re, signal, struct, sys, zlib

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
    elif head == b"RIFF" and data[8:12] == b"WAVE":
        wav_lsb(path, data)
    elif head == b"\x89PNG":
        png_palette(path, data)
    elif head[:2] == b"\xff\xd8":
        jpeg_extras(path, data)
    elif b"\x00" not in data[:4096] and len(data) < 500_000:
        text = data.decode("utf-8", "replace")
        if "�" not in text[:2000]:
            if os.path.basename(path) != "description.txt":
                decoders(text)
                substitution(text)
        else:
            xor_header(path, data)
    else:
        xor_header(path, data)


if __name__ == "__main__":
    main()
