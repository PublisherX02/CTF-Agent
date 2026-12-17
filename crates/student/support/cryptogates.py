#!/usr/bin/env python3
"""Textbook crypto, chosen by the shape of the data rather than by file or variable names.

Usage: python3 -I cryptogates.py <abs target file>

Stage 1 reads every small text file beside the target and collects: named integers, integer
lists, hex blobs, byte-string literals and known-plaintext hints. Stage 2 tries each attack
whose inputs are present. An answer is printed (GATE-FLAG) only when it decrypts to a
flag-shaped string, so a wrong guess stays silent. Runs once per folder. No network.
"""
import base64, ast, hashlib, itertools, math, os, re, signal, sys

FLAG = re.compile(rb"[A-Za-z0-9_]{2,20}\{[ -~]{3,200}?\}")
PREFIXES = [b"Securinets{", b"SECURINETS{", b"securinets{", b"picoCTF{", b"flag{", b"FLAG{", b"CTF{"]
FOUND = set()


def check(data, why):
    for m in FLAG.finditer(data):
        s = m.group(0)
        inner = s[s.index(b"{") + 1:-1]
        if s not in FOUND and inner.strip(b"?*.x") and b"????" not in inner:
            FOUND.add(s)
            print(f"GATE-FLAG: {s.decode('latin1')}  ({why})")
            sys.stdout.flush()
    return bool(FOUND)


def to_bytes(n):
    return n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")


class Limit(Exception):
    pass


def attempt(seconds, fn):
    """Run one attack with its own time budget; a failure in it never stops the others."""
    def over(*_):
        raise Limit()
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, over)
        signal.alarm(seconds)
    try:
        fn()
    except Limit:
        print(f"GATE-NOTE: {fn.__name__} did not finish in {seconds} s")
    except Exception as e:  # noqa: BLE001
        print(f"GATE-NOTE: {fn.__name__} failed: {type(e).__name__}")
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)


class Facts:
    def __init__(self, texts):
        self.files = [(n, t) for n, t in texts if n != "ctfa-facts.txt"]
        self.text = "\n".join(t for _, t in texts)
        self.sources = "\n".join(t for n, t in texts if n.endswith((".py", ".sage")))
        self.named = []  # (label, int)
        self.lists = []  # [int, ...]
        self.hexes = []  # bytes
        self.literals = []  # bytes
        for _, t in texts:
            self.collect(t)

    def collect(self, t):
        for m in re.finditer(r"\[[\s\d,xXa-fA-F]{8,}?\]|\[\s*\[[\s\d,\[\]]{8,}?\]\s*\]", t):
            try:
                v = ast.literal_eval(m.group(0))
            except (ValueError, SyntaxError, MemoryError):
                continue
            self.lists.append(v)
        for m in re.finditer(r"(?m)([A-Za-z_][A-Za-z0-9_ *^()]{0,30}?)\s*[:=]\s*\(?\s*(0x[0-9a-fA-F]+|\d+)\b(?![.\[])", t):
            label = m.group(1).strip().lower()
            v = int(m.group(2), 0)
            if (label, v) not in self.named:
                self.named.append((label, v))
        for m in re.finditer(r"(?<![0-9a-zA-Z])(?:[0-9a-f]{2}){16,}(?![0-9a-zA-Z])", t):
            h = m.group(0)
            if not h.isdigit():
                b = bytes.fromhex(h)
                if b not in self.hexes:
                    self.hexes.append(b)
        for m in re.finditer(r"\bb?(\"(?:\\.|[^\"\\\n]){3,200}\"|'(?:\\.|[^'\\\n]){3,200}')", t):
            try:
                v = ast.literal_eval("b" + m.group(1))
            except (ValueError, SyntaxError):
                continue
            if v not in self.literals:
                self.literals.append(v)

    def by_label(self, *names):
        out = []
        for label, v in self.named:
            words = re.split(r"[^a-z]+", label)
            if any(w in names or any(w.startswith(n) for n in names if len(n) > 2) for w in words if w):
                out.append(v)
        return out


# ---- RSA and friends ----------------------------------------------------------------------
def iroot(n, k):
    x = 1 << -(-n.bit_length() // k)
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            return x
        x = y


def factor(n, budget=200000):
    """Cheap factoring only: trial division, Fermat, Pollard p-1 and rho."""
    from sympy import isprime
    from sympy.ntheory.factor_ import pollard_pm1, pollard_rho, perfect_power

    if n == 1:
        return []
    if isprime(n):
        return [n]
    pp = perfect_power(n)
    if pp:
        f = factor(pp[0], budget)
        return None if f is None else f * pp[1]
    d = None
    for p in range(2, budget):
        if n % p == 0:
            d = p
            break
    if d is None:
        a = math.isqrt(n) + 1
        for _ in range(budget):
            b2 = a * a - n
            b = math.isqrt(b2)
            if b * b == b2 and a - b > 1:
                d = a - b
                break
            a += 1
    if d is None:
        d = pollard_pm1(n, B=budget, retries=2) or pollard_rho(n, max_steps=budget, retries=2)
    if not d or d in (1, n):
        return None
    left, right = factor(d, budget), factor(n // d, budget)
    return None if left is None or right is None else left + right


def decrypt_rsa(c, e, primes, why):
    phi, n = 1, 1
    for p in set(primes):
        k = primes.count(p)
        phi *= (p - 1) * p ** (k - 1)
        n *= p ** k
    g = math.gcd(e, phi)
    if g == 1:
        check(to_bytes(pow(c, pow(e, -1, phi), n)), why)
    elif g < 64 and len(primes) >= 1:
        from sympy.ntheory.residue_ntheory import nthroot_mod
        from sympy.ntheory.modular import crt

        roots = [nthroot_mod(c % p, e, p, all_roots=True) or [] for p in set(primes)]
        for pick in itertools.islice(itertools.product(*roots), 4096):
            check(to_bytes(int(crt(list(set(primes)), list(pick))[0])), why)


def rsa(f):
    big = [v for _, v in f.named if v.bit_length() > 100]
    lists = [l for l in f.lists if l and all(isinstance(x, int) for x in l)]
    exps = [v for v in f.by_label("e", "exp", "exponent") if 1 < v < 1 << 40] or [65537, 3]
    mods = f.by_label("n", "pubkey", "pub", "modulus", "public") + [v for l in lists for v in l if v.bit_length() > 250]
    mods = list(dict.fromkeys(m for m in mods if m.bit_length() > 100))
    cts = f.by_label("c", "ct", "cipher", "encrypted", "enc") + [v for l in lists for v in l if v.bit_length() > 250]
    cts = list(dict.fromkeys(cts + big))
    given = [v for v in f.by_label("p", "q", "r") if v.bit_length() > 60]
    for d in f.by_label("d"):
        for n, c in itertools.product(mods[:4], cts[:8]):
            if c < n and c != d:
                check(to_bytes(pow(c, d, n)), "RSA with the private exponent given")
    if not mods:
        return
    # One ciphertext, many moduli: a shared prime.
    shared = {}
    for i, a in enumerate(mods[:200]):
        for b in mods[i + 1:200]:
            g = math.gcd(a, b)
            if 1 < g < min(a, b):
                shared[a] = g
                shared[b] = g
    for e in exps[:3]:
        for n, p in shared.items():
            for c in cts[:400]:
                if c < n and not FOUND:
                    decrypt_rsa(c, e, [p, n // p], "RSA with a prime shared between two moduli")
        for n in mods[:6]:
            for c in cts[:8]:
                if c >= n or c == n:
                    continue
                if e <= 17:
                    r = iroot(c, e)
                    if r ** e == c:
                        check(to_bytes(r), "small exponent: a plain integer root")
                if FOUND:
                    return
            primes = [p for p in given if n % p == 0]
            left = n
            for p in set(primes):
                while left % p == 0:
                    left //= p
            if primes and left == 1:
                pass
            elif primes:
                primes, rest = [primes[0]], factor(n // primes[0])
                primes = primes + rest if rest else []
            else:
                primes = factor(n) or []
            if not primes:
                continue
            for c in cts[:8]:
                if c < n:
                    decrypt_rsa(c, e, primes, "RSA with the modulus factored")
                if FOUND:
                    return


# ---- discrete logarithm --------------------------------------------------------------------
def log_prime(p, g, y):
    """Pohlig-Hellman over the smooth part of the group order; returns (x mod M, M)."""
    from sympy.ntheory import discrete_log
    from sympy.ntheory.modular import crt

    order, rest, parts = p - 1, p - 1, []
    q = 2
    while q < 3_000_000 and rest > 1:
        if rest % q == 0:
            k = 0
            while rest % q == 0:
                rest //= q
                k += 1
            parts.append((q, k))
        q += 1 if q == 2 else 2
    xs, ms = [], []
    for q, k in parts:
        m = q ** k
        gq, yq = pow(g, order // m, p), pow(y, order // m, p)
        if gq == 1:
            continue
        while pow(gq, m // q, p) == 1:
            m //= q
        xs.append(int(discrete_log(p, yq, gq, order=m)))
        ms.append(m)
    if not ms:
        return 0, 1
    x, M = crt(ms, xs)
    return int(x), int(M)


def dlog(f):
    if not re.search(r"g\s*\*\*|pow\(\s*g\b|g\s*\^", f.text):
        return
    from sympy.ntheory.modular import solve_congruence

    mods = [v for v in f.by_label("p", "n", "q", "mod", "modulus") if v > 100]
    gens = [v for v in f.by_label("g", "base") if v > 1] or [2]
    ys = [v for l, v in f.named if "**" in l or "mod" in l or l in ("y", "h")]
    ys += [int(x) for x in re.findall(r"(?:\*\*|\^|mod)[^\n=:]{0,30}[=:]\s*(\d{2,})", f.text)]
    for p, g, y in itertools.product(mods[:2], gens[:2], list(dict.fromkeys(ys))[:3]):
        if y >= p or y in (g, p):
            continue
        primes = factor(p)
        if not primes:
            print("GATE-NOTE: discrete log: the modulus could not be factored")
            continue
        sols = [log_prime(q, g % q, y % q) for q in sorted(set(primes))]
        got = solve_congruence(*sols)
        if not got:
            continue
        x, M = int(got[0]), int(got[1])
        print(f"GATE-NOTE: discrete log found modulo a {M.bit_length()}-bit number")
        for k in range(20000):
            v = x + k * M
            if v.bit_length() > p.bit_length():
                break
            if check(to_bytes(v), "discrete logarithm (smooth group order)"):
                return
        if x < 10**12:
            print(f"GATE-NOTE: the logarithm is {x}")


# ---- bits hidden in quadratic residues -----------------------------------------------------
def residues(f):
    mods = [v for v in f.by_label("p") if v > 1000]
    for l in f.lists:
        if len(l) < 64 or not all(isinstance(x, int) and x > 1000 for x in l):
            continue
        for p in mods[:2]:
            sym = [pow(x % p, (p - 1) // 2, p) == 1 for x in l]
            for one in (True, False):
                bits = "".join("1" if s == one else "0" for s in sym)
                check(to_bytes(int(bits, 2)), "one bit per element from the Legendre symbol")


# ---- many encryptions of one text with biased random bytes ----------------------------------
def majority(f):
    for l in f.lists:
        if len(l) >= 30 and all(isinstance(r, list) and r and len(r) == len(l[0]) for r in l):
            for flip in (0, 255):
                out = bytearray()
                for col in zip(*l):
                    v = sum(1 << b for b in range(8) if 2 * sum((x >> b) & 1 for x in col) > len(col))
                    out.append(v ^ flip)
                check(bytes(out), "bitwise majority over many encryptions")


# ---- byte substitution tables and XOR -------------------------------------------------------
def tables(f):
    for l in f.lists:
        if len(l) == 256 and all(isinstance(x, int) and 0 <= x < 256 for x in l) and len(set(l)) == 256:
            inverse = {v: i for i, v in enumerate(l)}
            for h in f.hexes:
                check(bytes(inverse[b] for b in h), "inverted the substitution table from the source")


def xor(f):
    keys = [k for k in f.literals if 2 <= len(k) <= 64]
    keys += [w.encode() for w in re.findall(r"(?m)^(\S{4,64})$", f.text)][:40]
    lengths = [int(x) for x in re.findall(r"len\(\s*key\s*\)\s*==\s*(\d+)", f.sources)]
    for h in f.hexes[:20]:
        for k in keys[:60]:
            check(bytes(c ^ k[i % len(k)] for i, c in enumerate(h)), "XOR with a string found in the challenge files")
        # Shortest key first, over every flag start: the simplest key that works is the likely
        # one, and a longer key can always be bent to spell some flag start.
        before = len(FOUND)
        for n in (lengths or range(1, max(map(len, PREFIXES)) + 1)):
            for pre in PREFIXES:
                if n > len(pre) or len(FOUND) > before:
                    continue
                k = bytes(a ^ b for a, b in zip(h, pre[:n]))
                out = bytes(c ^ k[i % n] for i, c in enumerate(h))
                # A wrong key gives noise that can still contain `ab{...}` by chance. A right
                # one gives the whole flag start and readable text to the end.
                if out.startswith(pre) and all(32 <= c < 127 or c in (9, 10, 13) for c in out):
                    check(out, f"repeating XOR key of length {n} from the known flag start")


# ---- AES -----------------------------------------------------------------------------------
def aes(f):
    if "AES" not in f.text:
        return
    from Crypto.Cipher import AES

    blocks = [h for h in f.hexes if len(h) >= 16]
    keys = [k for k in f.literals if len(k) in (16, 24, 32)]
    # key = flag[:16] where the source shows how the flag text starts.
    for m in re.finditer(r"key\s*=\s*\w+\[:(\d+)\]", f.sources):
        n = int(m.group(1))
        keys += [k[:n] for k in f.literals if len(k) >= n and b"?" not in k[:n]]
    for h in blocks:
        for k in keys:
            if len(h) % 16 == 0:
                check(AES.new(k, AES.MODE_ECB).decrypt(h), "AES-ECB with a key written in the source")
                if len(h) >= 32:
                    check(AES.new(k, AES.MODE_CBC, h[:16]).decrypt(h[16:]), "AES-CBC, key from the source, IV in front")
    # One keystream used twice: a known message reveals the other.
    if "MODE_CTR" in f.text or "MODE_OFB" in f.text:
        known = [k for k in f.literals if len(k) >= 40]
        for a, b in itertools.permutations(blocks, 2):
            for msg in known:
                for skip in (0, 8, 16):
                    if len(a) > skip and len(b) > skip:
                        check(bytes(x ^ y ^ z for x, y, z in zip(a[skip:], b[skip:], msg)), "reused CTR keystream and a known message")
    # Keys built from a handful of byte values: try them all, meeting in the middle for two rounds.
    small = re.search(r"\[\s*b['\"]\\x(..)['\"]\s*,\s*b['\"]\\x(..)['\"]\s*\]", f.sources)
    hint = [k for k in f.literals if len(k) == 16 and b"?" not in k]
    hint += [m.encode() for m in re.findall(r"flag\[:16\]\s*=\s*['\"](.{16})['\"]", f.sources)]
    if small:
        alphabet = [int(small.group(1), 16), int(small.group(2), 16)]
        keys = [bytes(p) for p in itertools.product(alphabet, repeat=16)]
        for h in blocks:
            if len(h) % 16:
                continue
            for known in hint:
                middle = {AES.new(k, AES.MODE_ECB).encrypt(known): k for k in keys}
                for k2 in keys:
                    mid = AES.new(k2, AES.MODE_ECB).decrypt(h[:16])
                    if mid in middle:
                        k1 = middle[mid]
                        plain = AES.new(k1, AES.MODE_ECB).decrypt(AES.new(k2, AES.MODE_ECB).decrypt(h))
                        check(plain, "two small-key AES rounds, met in the middle")
                        break


# ---- RSA: two exponents on one message, and a private exponent that is too small ------------
def rsa_extra(f):
    big = list(dict.fromkeys(v for _, v in f.named if v.bit_length() > 100))
    mods = [v for v in f.by_label("n", "modulus", "pubkey") if v.bit_length() > 100][:3]
    exps = [v for v in f.by_label("e") if v > 2][:6]
    cts = [v for v in f.by_label("c", "ct", "cipher", "enc", "encrypted") if v.bit_length() > 100][:6] or big[:6]
    for n in mods:
        for e1, e2 in itertools.combinations(exps, 2):
            if math.gcd(e1, e2) != 1:
                continue
            a = pow(e1, -1, e2)
            b = (1 - a * e1) // e2
            for c1, c2 in itertools.permutations([c for c in cts if c < n], 2):
                try:
                    check(to_bytes(pow(c1, a, n) * pow(c2, b, n) % n), "common modulus, two exponents")
                except ValueError:
                    pass
    # Wiener: a large e usually means a small d.
    for n in mods:
        for e in [v for v in f.by_label("e") if v.bit_length() > n.bit_length() // 2]:
            num, den, k0, k1, d0, d1 = e, n, 0, 1, 1, 0
            while den:
                q = num // den
                num, den = den, num - q * den
                k0, k1 = k1, q * k1 + k0
                d0, d1 = d1, q * d1 + d0
                if not k1 or (e * d1 - 1) % k1:
                    continue
                phi = (e * d1 - 1) // k1
                s = n - phi + 1
                t = s * s - 4 * n
                if t >= 0 and math.isqrt(t) ** 2 == t:
                    for ct in cts:
                        if ct < n:
                            check(to_bytes(pow(ct, d1, n)), "Wiener: small private exponent")
                    break


# ---- ECDSA: the same nonce used twice ------------------------------------------------------
def nonce_reuse(f):
    orders = [v for v in f.by_label("n", "q", "order") if v.bit_length() > 100][:3]
    r, s = f.by_label("r"), f.by_label("s", "s1", "s2")
    z = f.by_label("z", "h", "hash", "m1", "m2", "z1", "z2", "h1", "h2")
    if not orders or not r or len(s) < 2 or len(z) < 2:
        return
    for n, (s1, s2), (z1, z2) in itertools.product(orders, itertools.permutations(s[:4], 2), itertools.permutations(z[:4], 2)):
        try:
            k = (z1 - z2) * pow(s1 - s2, -1, n) % n
            d = (s1 * k - z1) * pow(r[0], -1, n) % n
        except ValueError:
            continue
        check(to_bytes(d), "ECDSA private key from a repeated nonce")


# ---- weak random generators ----------------------------------------------------------------
def untemper(y):
    y ^= y >> 18
    y ^= (y << 15) & 0xEFC60000
    x = y
    for _ in range(4):
        x = y ^ ((x << 7) & 0x9D2C5680)
    y = x
    for _ in range(2):
        x = y ^ (x >> 11)
    return x & 0xFFFFFFFF


def try_stream(blobs, draw, why):
    """draw(n) gives n keystream bytes; XOR it over each blob."""
    for h in blobs:
        check(bytes(a ^ b for a, b in zip(h, draw(len(h)))), why)


def twister(f):
    import random

    for l in f.lists:
        if len(l) < 624 or not all(isinstance(x, int) and 0 <= x < 2 ** 32 for x in l):
            continue
        rng = random.Random()
        rng.setstate((3, tuple(untemper(x) for x in l[-624:]) + (624,), None))
        saved = rng.getstate()
        for draw in (lambda n: bytes(rng.getrandbits(8) for _ in range(n)),
                     lambda n: b"".join(rng.getrandbits(32).to_bytes(4, "big") for _ in range(n // 4 + 1)),
                     lambda n: b"".join(rng.getrandbits(32).to_bytes(4, "little") for _ in range(n // 4 + 1))):
            rng.setstate(saved)
            try_stream(f.hexes[:6], draw, "Mersenne Twister state rebuilt from 624 outputs")
        rng.setstate(saved)
        nxt = [rng.getrandbits(32) for _ in range(64)]
        check(b"".join(to_bytes(x) for x in nxt), "predicted Mersenne Twister outputs")


def congruential(f):
    if "%" not in f.sources and "lcg" not in f.text.lower():
        return
    for l in f.lists:
        if not (6 <= len(l) <= 2000 and all(isinstance(x, int) and x > 255 for x in l)):
            continue
        d = [b - a for a, b in zip(l, l[1:])]
        m = 0
        for a, b, c in zip(d, d[1:], d[2:]):
            m = math.gcd(m, c * a - b * b)
        if m <= max(l):
            continue
        try:
            a = d[1] * pow(d[0], -1, m) % m
            back = pow(a, -1, m)
        except ValueError:
            continue
        inc = (l[1] - a * l[0]) % m
        state, past = l[0], []
        for _ in range(8):
            state = (state - inc) * back % m
            past.append(state)
            check(to_bytes(state), "seed of a linear congruential generator")
        state, future = l[-1], []
        for _ in range(512):
            state = (a * state + inc) % m
            future.append(state)
        for pick in (lambda x: x & 255, lambda x: (x >> 16) & 255):
            try_stream(f.hexes[:6], lambda n: bytes(pick(x) for x in future[:n]) + bytes(max(0, n - 512)), "keystream from a rebuilt linear congruential generator")


def seeded(f):
    import random

    if "random.seed(" not in f.sources and "seed(" not in f.sources:
        return
    blobs = f.hexes[:2]
    if not blobs:
        return
    stamps = [v for _, v in f.named if 1_400_000_000 <= v <= 2_100_000_000]
    seeds = itertools.chain(range(100_000), *[range(t - 5000, t + 5000) for t in stamps[:3]])
    draws = [lambda r, n: bytes(r.randint(0, 255) for _ in range(n)), lambda r, n: bytes(r.getrandbits(8) for _ in range(n)),
             lambda r, n: bytes(r.randrange(256) for _ in range(n))]
    head = tuple(p[:6] for p in PREFIXES)
    for seed in seeds:
        for draw in draws:
            start = draw(random.Random(seed), 6)
            for h in blobs:
                if bytes(a ^ b for a, b in zip(h, start)).startswith(head):
                    check(bytes(a ^ b for a, b in zip(h, draw(random.Random(seed), len(h)))), f"random seeded with {seed}")
                    return


# ---- many-time pad: one keystream reused for several messages --------------------------------
def pad_model():
    """Character, pair and triple statistics of ordinary English, from the text built into Python."""
    import collections
    import pydoc_data.topics

    text = " ".join(" ".join(pydoc_data.topics.topics.values()).split()).encode("latin-1", "replace")
    one = collections.Counter(text)
    two = collections.Counter(zip(text, text[1:]))
    three = collections.Counter(zip(text, text[1:], text[2:]))
    single = [math.log((one.get(b, 0) + 0.01) / len(text)) for b in range(256)]
    pair = [[math.log((two.get((a, b), 0) + 0.05 * math.exp(single[b])) / (one.get(a, 0) + 0.05)) for b in range(256)] for a in range(256)]
    triple = {k: math.log(v / two[k[:2]]) for k, v in three.items()}
    return single, pair, triple


def recover(cts, model, fixed, key=None, triples=False, passes=4):
    """The key that makes all messages read best; positions in `fixed` are not changed."""
    single, pair, triple = model
    size = max(len(c) for c in cts)
    columns = [[i for i, c in enumerate(cts) if len(c) > p] for p in range(size)]
    if key is None:
        key = [max(range(256), key=lambda k: sum(single[cts[i][p] ^ k] for i in columns[p])) for p in range(size)]
    key = [fixed.get(p, k) for p, k in enumerate(key)]
    for _ in range(passes):
        changed = False
        for p in range(size):
            if p in fixed:
                continue
            # What surrounds position p in every message that reaches it.
            around = [[cts[i][j] ^ key[j] if 0 <= j < len(cts[i]) and j != p else None for j in range(p - 2, p + 3)] for i in columns[p]]
            heads = [cts[i][p] for i in columns[p]]

            def fit(k):
                total = 0.0
                for head, window in zip(heads, around):
                    window[2] = head ^ k
                    for j in (2, 3, 4):
                        a, b, c = window[j - 2], window[j - 1], window[j]
                        if c is None:
                            continue
                        if b is None:
                            total += single[c]
                        elif triples and a is not None:
                            seen = triple.get((a, b, c))
                            total += seen if seen is not None else pair[b][c] - 0.9
                        else:
                            total += pair[b][c]
                return total

            best = max(range(256), key=fit)
            if best != key[p] and fit(best) > fit(key[p]) + 1e-9:
                key[p], changed = best, True
        if not changed:
            break
    return key


def pad_blobs(text):
    out = [bytes.fromhex(h) for h in re.findall(r"(?<![0-9a-zA-Z])(?:[0-9a-f]{2}){16,}(?![0-9a-zA-Z])", text) if not h.isdigit()]
    for blob in re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])", text):
        if len(blob) % 4 == 0 and not re.fullmatch(r"[0-9a-fA-F]+", blob):
            try:
                out.append(base64.b64decode(blob, validate=True))
            except ValueError:
                pass
    return list(dict.fromkeys(c for c in out if 16 <= len(c) <= 2000))


def many_time_pad(f):
    # Messages sharing a key come together: several ciphertexts in one file of the challenge.
    cts = max((pad_blobs(t) for _, t in f.files), key=len, default=[])[:30]
    if len(cts) < 3:
        return
    model = pad_model()

    def score(key):
        plains = [bytes(a ^ b for a, b in zip(c, key)) for c in cts]
        return sum(model[1][a][b] for p in plains for a, b in zip(p, p[1:])) / sum(len(p) - 1 for p in plains), plains

    # Starting points: no assumption, or one message begins like a flag.
    starts = [{}] + [{p: a ^ b for p, (a, b) in enumerate(zip(c, pre))} for c in cts[:12] for pre in PREFIXES]
    first = recover(cts, model, {})
    ranked = sorted(((score(recover(cts, model, s, list(first), passes=2))[0], n) for n, s in enumerate(starts)), reverse=True)
    best = None
    for _, n in ranked[:4]:
        key = recover(cts, model, starts[n], recover(cts, model, starts[n], list(first)), triples=True, passes=6)
        value, plains = score(key)
        value += 0.02 if starts[n] else 0.0  # a known start wins a near tie
        if best is None or value > best[0]:
            best = (value, plains, bytes(key))
    _, plains, key = best
    for p in plains + [key]:
        covered = sum(len(c) >= len(p) for c in cts)
        if re.search(rb"(?i)(ctf|flag|securinets)\{", p):
            if covered >= 5 or p is key:
                check(p, "many-time pad: one key over several messages")
            else:
                print(f"GATE-NOTE: possible flag, too few messages to be sure: {p[:120].decode('latin1')!r}")
    text = b"".join(plains)
    if sum(chr(c).isalpha() or c == 32 for c in text) > 0.85 * len(text):
        for p in plains[:8]:
            print(f"GATE-NOTE: many-time pad reads: {p[:160].decode('latin1')!r}")


def main():
    target = sys.argv[1]
    folder = os.path.dirname(target)
    texts, seen = [], set()
    for name in sorted(os.listdir(folder)):
        p = os.path.join(folder, name)
        if os.path.isfile(p) and os.path.getsize(p) <= 400_000 and name != "challenge.json":
            data = open(p, "rb").read()
            if b"\x00" not in data[:4096] and data not in seen:
                seen.add(data)
                texts.append((name, data.decode("utf-8", "replace")))
    facts_file = "ctfa-facts.txt"
    if os.path.exists(facts_file):
        data = open(facts_file, "rb").read(400_000)
        if data not in seen:
            texts.append((facts_file, data.decode("utf-8", "replace")))
    if not texts:
        return
    facts = Facts(texts)
    # No limit on the number of runs; an identical set of numbers, data and sources is skipped.
    material = repr((sorted(facts.named), facts.lists, sorted(facts.hexes), facts.sources))
    mark = ".cryptogates-" + hashlib.sha256(material.encode()).hexdigest()[:16]
    if os.path.exists(mark):
        return
    open(mark, "w").close()
    for seconds, gate in [(60, tables), (60, xor), (120, majority), (120, residues), (600, aes), (900, rsa), (120, rsa_extra), (60, nonce_reuse), (120, twister), (60, congruential), (600, seeded), (900, dlog), (60, many_time_pad)]:
        def run(g=gate):
            g(facts)
        run.__name__ = gate.__name__
        if not FOUND:
            attempt(seconds, run)


if __name__ == "__main__":
    main()
