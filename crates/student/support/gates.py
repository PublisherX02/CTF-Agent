#!/usr/bin/env python3
"""Deterministic "thinking gates" for the student edition. Reads files only; starts nothing.

Usage: python3 -I gates.py <abs target file>

Each gate has a cue (what must be true of the file or the challenge text) and an action. A gate
prints GATE-FLAG only when its answer follows from what it read; anything less is a GATE-NOTE.
The challenge text is description.txt next to the target, when there is one.
Gates: quiz (base conversions in the text), source (literal checks in Java/C/JS/Python), keyed
(a cipher key quoted in the text), nibble (a-p base-16 with a repeating shift), blocks (scrambled
fixed-size blocks), listing (evaluate an x86 assembly dump), planes (image bit planes).
"""
import base64, binascii, itertools, os, re, sys, urllib.parse

FLAG = re.compile(r"[A-Za-z0-9_]{2,20}\{[ -~]{2,120}?\}")
INNER = re.compile(r"^[ -~]{1,120}$")


def read(path, limit=2_000_000):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def with_facts(desc):
    """The challenge text plus what earlier steps learnt (written by ctfa-student)."""
    if os.path.exists("ctfa-facts.txt"):
        desc += "\n" + open("ctfa-facts.txt", errors="replace").read(100_000)
    return desc


def wrapper_word(desc):
    """The flag's outer word, when the challenge text names it."""
    m = re.search(r"(?i)flag format\s*:?\s*([A-Za-z0-9_]+)\{", desc) or re.search(r"([A-Za-z0-9_]*(?:CTF|ctf|flag)[A-Za-z0-9_]*)\{", desc)
    if m:
        return m.group(1)
    return "picoCTF" if re.search(r"(?i)picoctf", desc) else None


def note(text):
    print("GATE-NOTE: " + text[:300])


def answer(value, desc, why):
    value = value.strip()
    m = FLAG.search(value)
    if m:
        print(f"GATE-FLAG: {m.group(0)}  ({why})")
        return
    word = wrapper_word(desc)
    if word and INNER.match(value):
        print(f"GATE-FLAG: {word}{{{value}}}  ({why})")
    else:
        note(f"{why}: {value}")


# ---- quiz: conversions asked for in the challenge text -------------------------------------
def gate_quiz(desc):
    low = desc.lower()
    target = None
    for m in re.finditer(r"\b(?:in|to|into)\s+(decimal|binary|hex\w*|ascii)\b", low):
        target = m.group(1)
    lit = re.search(r"\b(0x[0-9a-fA-F]+|0b[01]+)\b", desc) or re.search(r"\b(\d+)\s*\(base\s*(\d+)\)", desc)
    if target and lit:
        s = lit.group(1)
        base = int(lit.group(2)) if lit.lastindex == 2 else (16 if s.lower().startswith("0x") else 2)
        n = int(s, base)
        if target == "decimal":
            out = str(n)
        elif target == "binary":
            out = bin(n)[2:]
        elif target.startswith("hex"):
            out = hex(n)
        else:
            out = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big").decode("latin1")
        answer(out, desc, f"converted {s} to {target}")
        return
    for tok in re.findall(r"(?<![\w+/=])[A-Za-z0-9+/]{12,}={0,2}(?![\w+/=])", desc):
        if len(tok) % 4 == 0:
            try:
                out = base64.b64decode(tok, validate=True).decode("ascii")
            except (ValueError, binascii.Error, UnicodeDecodeError):
                continue
            if out.isprintable():
                answer(out, desc, "base64 text quoted in the challenge")
                return


# ---- source: literal checks in a password checker ------------------------------------------
def literal_value(tok):
    tok = tok.strip()
    if len(tok) >= 3 and tok[0] == tok[-1] == "'":
        return ord(bytes(tok[1:-1], "latin1").decode("unicode_escape")[0])
    if re.fullmatch(r"0[0-7]+", tok):
        return int(tok, 8)
    return int(tok, 0)


def layers(s):
    """Undo URL, base64 and hex layers, in whatever order they apply."""
    seen, todo = {s}, [s]
    while todo and len(seen) < 24:
        x = todo.pop()
        nxt = [urllib.parse.unquote(x)]
        for f in (lambda v: base64.b64decode(v, validate=True), bytes.fromhex):
            try:
                nxt.append(f(x).decode("ascii"))
            except (ValueError, binascii.Error, UnicodeDecodeError):
                pass
        for y in nxt:
            if y and y.isprintable() and y not in seen:
                seen.add(y)
                todo.append(y)
                yield y


def checked(text, desc, value):
    """Ask the interpreter whether the file's own check accepts this reading."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("invert", os.path.join(os.path.dirname(os.path.abspath(__file__)), "invert.py"))
    invert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(invert)
    word = wrapper_word(desc)
    python = bool(re.search(r"(?m)^\s*def \w+\(", text))
    return invert.accepts(text, python, [value] + ([f"{word}{{{value}}}"] if word else []))


def gate_source(text, desc):
    if not re.search(r"(?i)check|password|passwd|equals|strcmp|flag", text):
        return
    at = {int(i): literal_value(c) for i, c in re.findall(r"(?:charAt\(|\b\w+\[)\s*(\d+)\s*[\)\]]\s*==\s*('(?:\\.|[^'])')", text)}
    if len(at) >= 4 and sorted(at) == list(range(len(at))):
        answer("".join(chr(at[i]) for i in range(len(at))), desc, "one comparison per character in the source")
    solve_equations(text, desc)
    for m in re.finditer(r"(?:\.equals|strcmp\s*\([^,]+,)\s*\(?\s*\"([^\"]{4,100})\"", text):
        if checked(text, desc, m.group(1)) is not False:
            answer(m.group(1), desc, "the source compares the input with this text")
    keys = [0] + [int(k, 0) for k in re.findall(r"\^\s*(0x[0-9a-fA-F]+|\d+)", text)][:3]
    for body in re.findall(r"(?:byte|char|int)\s*(?:\[\s*\])?\s*\w*\s*(?:\[\s*\d*\s*\])?\s*=\s*\{([^{}]{8,4000})\}", text):
        try:
            values = [literal_value(t) for t in re.sub(r"//[^\n]*|\(byte\)", "", body).split(",") if t.strip()]
        except (ValueError, IndexError):
            continue
        if not values:
            continue
        for k in keys:
            if all(0 <= v < 256 for v in values):
                raw = bytes(v ^ k for v in values)
            else:
                raw = b"".join(((v ^ k) & 0xFFFFFFFF).to_bytes(4, "big") for v in values)
            if len(raw) >= 6 and all(32 <= c < 127 for c in raw):
                value, how = raw.decode(), "read the constant array in the source" + (f" XOR {k:#x}" if k else "")
                verdict = checked(text, desc, value)
                if verdict or (verdict is None and re.search(r"\w{2,20}\{.*\}", value)):
                    answer(value, desc, how)
                    break
                if verdict is None:
                    print(f"GATE-NOTE: unverified, {how}: {value}")
    for lit in re.findall(r"\"([A-Za-z0-9+/=%]{24,})\"", text):
        for y in layers(lit):
            if "%" not in y and re.fullmatch(r"[A-Za-z0-9_{}!@#$.\-]{6,}", y) and re.search(r"_|\{", y):
                answer(y, desc, "decoded a text constant in the source")
                return


def solve_equations(text, desc):
    """Invert per-character checks such as (s[3] ^ 0x21) == 0x55 or s[0] + s[1] == 200."""
    term = r"\(?\s*(?:\(\w+\)\s*)?(\w+)\[(\d+)\]\s*(?:([-+^*])\s*(?:(\w+)\[(\d+)\]|(0x[0-9a-fA-F]+|\d+)))?\s*\)?"
    found = re.findall(term + r"\s*(?:==|!=)\s*(0x[0-9a-fA-F]+|\d+|'(?:\\.|[^'])')", text)
    if len(found) < 4:
        return
    import collections, z3

    name = collections.Counter(f[0] for f in found).most_common(1)[0][0]
    cells = {}
    cell = lambda i: cells.setdefault(int(i), z3.BitVec(f"c{int(i)}", 32))
    solver = z3.Solver()
    solver.set("timeout", 20000)
    for n, i, op, n2, j, k, want in found:
        if n != name or (n2 and n2 != name) or int(i) > 200:
            continue
        v = cell(i)
        if op:
            other = cell(j) if n2 else z3.BitVecVal(int(k, 0), 32)
            v = {"+": v + other, "-": v - other, "^": v ^ other, "*": v * other}[op]
        solver.add(v == literal_value(want))
    if len(cells) < 4 or sorted(cells) != list(range(len(cells))):
        return
    for c in cells.values():
        solver.add(c >= 32, c <= 126)
    if solver.check() != z3.sat:
        return
    m = solver.model()
    value = "".join(chr(m.eval(cells[i], model_completion=True).as_long()) for i in range(len(cells)))
    solver.add(z3.Or([c != m.eval(c, model_completion=True) for c in cells.values()]))
    if solver.check() == z3.unsat:
        answer(value, desc, "inverted the per-character checks")


# ---- keyed: a key quoted in the challenge text ---------------------------------------------
def vigenere(c, key, sign):
    out, j = [], 0
    for ch in c:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base + sign * (ord(key[j % len(key)].lower()) - 97)) % 26 + base))
            j += 1
        else:
            out.append(ch)
    return "".join(out)


def gate_keyed(text, desc):
    for key in re.findall(r"(?i)\bkey\b[^'\"\n]{0,20}['\"]([A-Za-z]{2,30})['\"]", desc):
        for sign in (-1, 1):
            m = FLAG.search(vigenere(text, key, sign))
            if m:
                print(f"GATE-FLAG: {m.group(0)}  (Vigenere with the key '{key}' from the challenge text)")
                return


# ---- nibble: two letters a-p per byte, shifted by a short repeating key --------------------
def gate_nibble(cipher, desc):
    import z3

    values = [ord(c) - 97 for c in cipher]
    if len(values) % 2:
        return
    charsets = [("hex digits", "0123456789abcdef"), ("letters, digits, _", "abcdefghijklmnopqrstuvwxyz0123456789_{}")]
    for name, allowed in charsets:
        for klen in range(1, 16):
            key = [z3.BitVec(f"k{i}", 8) for i in range(klen)]
            s = z3.Solver()
            s.set("timeout", 20000)
            for k in key:
                s.add(z3.ULT(k, 16))
            out = []
            for i in range(0, len(values), 2):
                hi = (z3.BitVecVal(values[i], 8) - key[i % klen]) & 15
                lo = (z3.BitVecVal(values[i + 1], 8) - key[(i + 1) % klen]) & 15
                b = hi * 16 + lo
                s.add(z3.Or([b == ord(c) for c in allowed]))
                out.append(b)
            found = []
            while len(found) < 4 and s.check() == z3.sat:
                m = s.model()
                found.append("".join(chr(m.eval(b, model_completion=True).as_long()) for b in out))
                s.add(z3.Or([k != m.eval(k, model_completion=True) for k in key]))
            if len(found) == 1:
                answer(found[0], desc, f"two-letter base-16 with a shift key of length {klen}; only one key gives {name}")
                return
            if found:
                note(f"nibble cipher, key length {klen}: several readings, first: {found[0]}")
                return


# ---- blocks: fixed-size blocks scrambled the same way --------------------------------------
def gate_blocks(text):
    text = text.strip("\n")
    if not 12 <= len(text) <= 4000:
        return
    for n in range(2, 7):
        for p in itertools.permutations(range(n)):
            plain = "".join("".join(text[i + j] for j in p) if i + n <= len(text) else text[i:] for i in range(0, len(text), n))
            if re.search(r"(?i)the flag is|picoCTF\{|securinets\{", plain):
                m = FLAG.search(plain)
                if m:
                    print(f"GATE-FLAG: {m.group(0)}  (blocks of {n} letters put back in order)")
                    return


# ---- listing: evaluate an x86 dump with <+N> line markers ----------------------------------
REG32 = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"]


def gate_listing(text, desc):
    lines = []
    for raw in text.splitlines():
        m = re.search(r"<\+(\d+)>:?\s+(\w+)\s*(.*)", raw)
        if m:
            lines.append((int(m.group(1)), m.group(2).lower(), re.sub(r"\s*[#;].*", "", m.group(3)).strip()))
    if len(lines) < 3:
        return
    where = {off: i for i, (off, _, _) in enumerate(lines)}
    args = []
    call = re.search(r"\w+\(\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+))*)\s*\)", desc)
    if call:
        args = [int(a, 0) for a in call.group(1).split(",")]
    wide = any(re.search(r"\br(ax|bp|sp|di|si)\b", o) for _, _, o in lines)
    r = {n: 0 for n in ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"]}
    mem = {}
    r["rsp"] = 0x100000
    if wide:
        for n, a in zip(["rdi", "rsi", "rdx", "rcx"], args):
            r[n] = a
    else:
        for i, a in enumerate(args):
            mem[0x100004 + 4 * i] = a

    def name(reg):
        return "r" + reg[1:] if reg.startswith("e") else reg

    def size_of(op):
        if "QWORD" in op or re.fullmatch(r"r(ax|bx|cx|dx|si|di|bp|sp)", op):
            return 8
        return 1 if "BYTE" in op or op in ("al", "bl", "cl", "dl") else 4

    def addr(op):
        inner = op[op.index("[") + 1:op.rindex("]")]
        total = 0
        for sign, term in re.findall(r"([+-]?)\s*([^+\-]+)", inner):
            v = 1
            for f in term.strip().split("*"):
                v *= r[name(f)] if name(f) in r else int(f, 0)
            total += -v if sign == "-" else v
        return total

    def get(op):
        op = op.strip()
        if "[" in op:
            return mem.get(addr(op), 0) & ((1 << 8 * size_of(op)) - 1)
        if op in ("al", "bl", "cl", "dl"):
            return r["r" + op[0] + "x"] & 255
        if name(op) in r:
            return r[name(op)] & ((1 << 8 * size_of(op)) - 1)
        return int(op.split()[0], 0)

    def put(op, v):
        v &= (1 << 8 * size_of(op)) - 1
        if "[" in op:
            mem[addr(op)] = v
        elif op in ("al", "bl", "cl", "dl"):
            n = "r" + op[0] + "x"
            r[n] = (r[n] & ~255) | v
        else:
            r[name(op)] = v

    def signed(v, bits):
        return v - (1 << bits) if v >> (bits - 1) else v

    pc, flags, step = 0, (0, 0, 32), 0
    while pc < len(lines):
        step += 1
        if step > 2_000_000:
            return note("assembly listing did not finish")
        _, op, rest = lines[pc]
        a = [x.strip() for x in rest.split(",")] if rest else []
        pc += 1
        if op in ("ret", "retq"):
            break
        if op in ("nop", "endbr64", "endbr32"):
            continue
        if op.startswith("push"):
            r["rsp"] -= 8 if wide else 4
            mem[r["rsp"]] = get(a[0])
        elif op.startswith("pop"):
            put(a[0], mem.get(r["rsp"], 0))
            r["rsp"] += 8 if wide else 4
        elif op == "leave":
            r["rsp"] = r["rbp"]
            r["rbp"] = mem.get(r["rsp"], 0)
            r["rsp"] += 8 if wide else 4
        elif op in ("mov", "movzx", "movabs"):
            put(a[0], get(a[1]))
        elif op == "movsx":
            put(a[0], signed(get(a[1]), 8 * size_of(a[1])))
        elif op == "lea":
            put(a[0], addr(a[1]))
        elif op in ("add", "sub", "and", "or", "xor", "imul", "shl", "sal", "shr", "sar"):
            bits = 8 * size_of(a[0])
            if op == "imul" and len(a) == 3:
                x, y = get(a[1]), get(a[2])
            else:
                x, y = get(a[0]), get(a[1]) if len(a) > 1 else 1
            v = {"add": lambda: x + y, "sub": lambda: x - y, "and": lambda: x & y, "or": lambda: x | y,
                 "xor": lambda: x ^ y, "imul": lambda: x * y, "shl": lambda: x << (y & 63), "sal": lambda: x << (y & 63),
                 "shr": lambda: x >> (y & 63), "sar": lambda: signed(x, bits) >> (y & 63)}[op]()
            put(a[0], v)
        elif op in ("inc", "dec", "neg", "not"):
            x = get(a[0])
            put(a[0], {"inc": x + 1, "dec": x - 1, "neg": -x, "not": ~x}[op])
        elif op in ("cmp", "test"):
            bits = 8 * max(size_of(a[0]), size_of(a[1])) if "[" not in a[0] else 8 * size_of(a[0])
            x, y = get(a[0]), get(a[1]) & ((1 << bits) - 1)
            flags = (x, y, bits) if op == "cmp" else (x & y, 0, bits)
        elif op.startswith("j"):
            x, y, bits = flags
            sx, sy = signed(x, bits), signed(y, bits)
            take = {"jmp": True, "je": x == y, "jz": x == y, "jne": x != y, "jnz": x != y,
                    "jg": sx > sy, "jge": sx >= sy, "jl": sx < sy, "jle": sx <= sy,
                    "ja": x > y, "jae": x >= y, "jb": x < y, "jbe": x <= y}.get(op)
            if take is None:
                return note("assembly listing uses a jump this evaluator does not know: " + op)
            if take:
                m = re.search(r"<\w*\+(\d+)>", rest)
                if not m or int(m.group(1)) not in where:
                    return note("assembly listing jumps outside the dump")
                pc = where[int(m.group(1))]
        else:
            return note("assembly listing uses an instruction this evaluator does not know: " + op)
    eax = r["rax"] & 0xFFFFFFFF
    low = desc.lower()
    value = str(eax) if re.search(r"\bdecimal\b", low) else hex(eax)
    if re.search(r"0x", desc) and "hexadecimal value" in low:
        print(f"GATE-FLAG: {value}  (eax after running the listing)")
        note("eax = " + value)
        return
    answer(value, desc, "eax after evaluating the listing")


# ---- planes: each bit of each channel as its own picture -----------------------------------
def gate_planes(path):
    from PIL import Image

    im = Image.open(path)
    if im.width * im.height > 20_000_000:
        return
    im = im.convert("RGBA")
    stem = os.path.splitext(os.path.basename(path))[0][:40]
    made = 0
    for c, band in zip("RGBA", im.split()):
        for bit in (0, 1):
            plane = band.point(lambda v, b=bit: 0 if (v >> b) & 1 else 255)
            lo, hi = plane.getextrema()
            if lo != hi:
                plane.save(f"drawing_plane_{stem}_{c}{bit}.png")
                made += 1
    print(f"GATE-NOTE: wrote {made} bit-plane pictures of {os.path.basename(path)}")


def main():
    target = sys.argv[1]
    folder = os.path.dirname(target)
    name = os.path.basename(target).lower()
    with open(target, "rb") as f:
        head = f.read(16)
    if head.startswith((b"\x89PNG", b"BM")):
        return gate_planes(target)
    text = read(target)
    desc = read(os.path.join(folder, "description.txt"), 20_000)
    if name != "description.txt":
        desc = with_facts(desc)
    if name == "description.txt":
        others = [f for f in os.listdir(folder)
                  if f != "description.txt" and not f.startswith(".") and os.path.getsize(os.path.join(folder, f)) > 0]
        if not others:
            gate_quiz(desc)
        cipher = re.findall(r"(?<![A-Za-z])[a-p]{32,}(?![A-Za-z])", desc)
    else:
        if name.endswith((".java", ".js", ".c", ".cpp", ".cs", ".py")):
            gate_source(text, desc)
        else:
            gate_keyed(text, desc)
            gate_listing(text, desc)
            if re.search(r"(?i)block|scrambl|transpos", desc):
                gate_blocks(text)
        cipher = []
    # The a-p cipher needs a script that builds its alphabet that way.
    scripts = [read(os.path.join(folder, f)) for f in os.listdir(folder) if f.endswith(".py")]
    if cipher and any("ascii_lowercase[:16]" in s for s in scripts):
        gate_nibble(cipher[0], desc)


if __name__ == "__main__":
    main()
