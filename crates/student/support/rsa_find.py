#!/usr/bin/env python3
"""Weak-RSA finder for the student edition. Offline, bounded, reads only the folder of TARGET.

It collects RSA moduli / exponents / ciphertexts from the files next to the target (PEM public
keys, text or JSON with n, e, c values, decimal or hex), then tries the textbook attacks that need
no guessing:
  - small exponent: the e-th root of c (also c + k*n for small k)
  - Hastad broadcast: the same message under e different moduli
  - a prime shared between two moduli (gcd)
  - Fermat factoring (two primes close together)
  - trial division and Pollard rho for small moduli
A recovered plaintext is printed. It is then tried as a key (AES-ECB/CBC/CTR, Fernet) on the
other files in the folder. Every result is checked: it only counts when it reads as text or shows
a flag-shaped string.

Output lines start with RSA-: RSA-PLAIN, RSA-FLAG, RSA-NOTE.
"""
import base64
import binascii
import hashlib
import itertools
import json
import math
import os
import re
import sys
import time

try:
    import gmpy2
    from gmpy2 import mpz
except Exception:  # pragma: no cover
    gmpy2 = None

BUDGET = 240.0
START = time.time()
FLAG = re.compile(rb"[A-Za-z0-9_]{2,16}\{[ -~]{4,100}\}")


def left():
    return BUDGET - (time.time() - START)


def iroot(x, e):
    if gmpy2:
        r, exact = gmpy2.iroot(mpz(x), e)
        return int(r), bool(exact)
    lo, hi = 0, 1 << (x.bit_length() // e + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**e <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo, lo**e == x


def to_bytes(m):
    return int(m).to_bytes((int(m).bit_length() + 7) // 8 or 1, "big")


def readable(b):
    if not b:
        return False
    ok = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13))
    return ok / len(b) > 0.9


def say(kind, text):
    print(f"RSA-{kind} {text}", flush=True)


def parse_int(s):
    s = s.strip()
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        if re.fullmatch(r"\d+", s):
            return int(s)
        if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) >= 32:
            return int(s, 16)
    except Exception:
        pass
    return None


def collect(folder, target):
    ns, es, cs = {}, {}, {}
    pairs = []  # (label, n, e)
    ciphers = []  # (label, c)
    blobs = []  # (name, bytes) other files
    for name in sorted(os.listdir(folder)):
        p = os.path.join(folder, name)
        if not os.path.isfile(p) or os.path.getsize(p) > 8 << 20:
            continue
        raw = open(p, "rb").read()
        txt = raw.decode("latin1")
        if b"BEGIN PUBLIC KEY" in raw or b"BEGIN RSA PUBLIC KEY" in raw:
            try:
                from cryptography.hazmat.primitives.serialization import load_pem_public_key

                k = load_pem_public_key(raw).public_numbers()
                pairs.append((name, k.n, k.e))
            except Exception as ex:
                say("NOTE", f"could not read {name}: {ex}")
            continue
        found = False
        # labelled values: n1: 123, "N": "123", e = 5, c2 = 0x...
        for m in re.finditer(r"[\"']?\b([nNeEcC][0-9]{0,2})[\"']?\s*[:=]\s*[\"']?(0x[0-9a-fA-F]+|[0-9]+|[0-9a-fA-F]{64,})", txt):
            lab, val = m.group(1), parse_int(m.group(2))
            if val is None:
                continue
            found = True
            idx = lab[1:]
            kind = lab[0].lower()
            {"n": ns, "e": es, "c": cs}[kind][(name, idx)] = val
        # JSON objects
        try:
            j = json.loads(txt)
            if isinstance(j, dict):
                for k, v in j.items():
                    if isinstance(v, (str, int)) and k.lower() in ("n", "e", "c"):
                        v = v if isinstance(v, int) else parse_int(v)
                        if v is not None:
                            {"n": ns, "e": es, "c": cs}[k.lower()][(name, "")] = v
                            found = True
        except Exception:
            pass
        # a file that is one big decimal number: a ciphertext
        t = txt.strip()
        if re.fullmatch(r"\d{40,}", t):
            ciphers.append((name, int(t)))
            found = True
        if not found:
            blobs.append((name, raw))
    # pair up n/e/c by their index (and file)
    for (fn, idx), n in ns.items():
        e = es.get((fn, idx)) or es.get((fn, "")) or next(iter(es.values()), None) or 65537
        pairs.append((f"{fn}:{idx}", n, e))
        c = cs.get((fn, idx))
        if c is not None:
            ciphers.append((f"{fn}:c{idx}", c))
    for (fn, idx), c in cs.items():
        if not any(l == f"{fn}:c{idx}" for l, _ in ciphers):
            ciphers.append((f"{fn}:c{idx}", c))
    return pairs, ciphers, blobs, cs


def decrypt_with(p, q, e, c_list, n):
    phi = (p - 1) * (q - 1)
    try:
        d = pow(e, -1, phi)
    except Exception:
        return []
    return [(label, pow(c, d, n)) for label, c in c_list if c < n]


def attack(pairs, ciphers):
    plains = []
    seen = set()

    def report(label, m, how):
        b = to_bytes(m)
        key = (label, b)
        if key in seen:
            return
        seen.add(key)
        say("PLAIN", f"{how} on {label}: {b[:120]!r}")
        for f in FLAG.findall(b):
            say("FLAG", f.decode("latin1"))
        plains.append(b)

    for label, n, e in pairs:
        say("NOTE", f"{label}: {n.bit_length()}-bit modulus, e={e}")
    # 1. small exponent (plain root, then c + k*n)
    for label, n, e in pairs:
        if e > 65:
            continue
        for cl, c in ciphers:
            if c >= n:
                continue
            for k in range(0, 1 << 18):
                if left() < 0:
                    break
                r, exact = iroot(c + k * n, e)
                if exact:
                    report(cl, r, f"{e}-th root (k={k})")
                    break
    # 2. Hastad: same e, at least e different moduli, ciphertexts paired by label index
    by_e = {}
    for label, n, e in pairs:
        by_e.setdefault(e, []).append((label, n))
    for e, group in by_e.items():
        if e > 65 or len(group) < 2:
            continue
        cmap = {l.split(":c")[-1]: c for l, c in ciphers if ":c" in l}
        usable = []
        for label, n in group:
            idx = label.split(":")[-1]
            if idx in cmap:
                usable.append((n, cmap[idx]))
        if len(usable) >= 2:
            N = 1
            for n, _ in usable:
                N *= n
            x = 0
            for n, c in usable:
                Ni = N // n
                x += c * Ni * pow(Ni, -1, n)
            r, exact = iroot(x % N, e)
            if exact:
                report("hastad", r, f"Hastad broadcast over {len(usable)} moduli")
    # 3. shared primes
    for (l1, n1, e1), (l2, n2, e2) in itertools.combinations(pairs, 2):
        if n1 == n2:
            continue
        g = math.gcd(n1, n2)
        if 1 < g < n1:
            say("NOTE", f"{l1} and {l2} share a prime factor")
            for (l, n, e) in ((l1, n1, e1), (l2, n2, e2)):
                p = g
                q = n // g
                for lab, m in decrypt_with(p, q, e, ciphers, n):
                    report(lab, m, f"shared prime with {l}")
    # 4. Fermat / 5. small
    for label, n, e in pairs:
        if left() < 0:
            break
        a = math.isqrt(n)
        if a * a < n:
            a += 1
        for _ in range(200000):
            b2 = a * a - n
            b = math.isqrt(b2)
            if b * b == b2:
                p, q = a - b, a + b
                if 1 < p < n:
                    say("NOTE", f"{label}: close primes (Fermat)")
                    for lab, m in decrypt_with(p, q, e, ciphers, n):
                        report(lab, m, "Fermat")
                break
            a += 1
        if n.bit_length() <= 120:
            f = rho(n)
            if f and 1 < f < n:
                for lab, m in decrypt_with(f, n // f, e, ciphers, n):
                    report(lab, m, "Pollard rho")
    return plains


def rho(n):
    if n % 2 == 0:
        return 2
    for c in range(1, 20):
        x = y = 2
        d = 1
        steps = 0
        while d == 1 and steps < 400000 and left() > 0:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
            steps += 1
        if 1 < d < n:
            return d
    return None


def try_keys(plains, blobs):
    """A recovered plaintext may be a key for the other files."""
    try:
        from Crypto.Cipher import AES
    except Exception:
        AES = None
    for pb in plains:
        cands = []
        for variant in (pb, pb.strip(), pb.lstrip(b"\x00"), pb[-32:], pb[-16:], hashlib.sha256(pb).digest(), hashlib.md5(pb).digest()):
            if len(variant) in (16, 24, 32) and variant not in cands:
                cands.append(variant)
        # the key may sit after padding bytes
        i = pb.find(b"\x00")
        if i >= 0 and len(pb[i + 1 :]) in (16, 24, 32):
            cands.append(pb[i + 1 :])
        # XOR with the recovered value, repeated if the file is longer
        for name, raw in blobs:
            for how, data in blob_views(raw):
                if len(pb) < 8 or len(data) < 8:
                    continue
                out = bytes(b ^ pb[i % len(pb)] for i, b in enumerate(data[:4096]))
                f = FLAG.search(out)
                if f or readable(out[:200]):
                    say("PLAIN", f"XOR of {name} ({how}) with the recovered value: {out[:160]!r}")
                    if f:
                        say("FLAG", f.group(0).decode("latin1"))
                    break
        for name, raw in blobs:
            datas = [raw]
            t = raw.strip()
            for dec in (lambda s: base64.b64decode(s, validate=False), lambda s: binascii.unhexlify(s)):
                try:
                    datas.append(dec(t))
                except Exception:
                    pass
            # Fernet token
            for k in cands:
                if len(k) == 32:
                    try:
                        from cryptography.fernet import Fernet

                        out = Fernet(base64.urlsafe_b64encode(k)).decrypt(t)
                        say("PLAIN", f"Fernet on {name}: {out[:120]!r}")
                        for f in FLAG.findall(out):
                            say("FLAG", f.decode("latin1"))
                    except Exception:
                        pass
            if not AES:
                continue
            for data in datas:
                if len(data) < 16 or len(data) > (4 << 20):
                    continue
                for k in cands:
                    outs = []
                    if len(data) % 16 == 0:
                        outs.append(("AES-ECB", AES.new(k, AES.MODE_ECB).decrypt(data)))
                        outs.append(("AES-CBC (zero IV)", AES.new(k, AES.MODE_CBC, bytes(16)).decrypt(data)))
                        outs.append(("AES-CBC (IV first)", AES.new(k, AES.MODE_CBC, data[:16]).decrypt(data[16:]) if len(data) > 16 else b""))
                    outs.append(("AES-CTR", AES.new(k, AES.MODE_CTR, nonce=b"").decrypt(data)))
                    for how, o in outs:
                        if o and (readable(o[:200]) or FLAG.search(o)):
                            say("PLAIN", f"{how} on {name} with the recovered key: {o[:160]!r}")
                            for f in FLAG.findall(o):
                                say("FLAG", f.decode("latin1"))


def blob_views(raw):
    """The ways a file's bytes can be read: as they are, base64, hex, or one big decimal number."""
    # Text that is itself readable is not a blob to XOR (two texts XOR to readable noise).
    views = [] if readable(raw[:4096]) else [("raw", raw)]
    t = raw.strip()
    try:
        b = base64.b64decode(t, validate=True)
        if len(b) >= 8:
            views.append(("base64", b))
    except Exception:
        pass
    try:
        b = binascii.unhexlify(t)
        if len(b) >= 8:
            views.append(("hex", b))
    except Exception:
        pass
    if re.fullmatch(rb"\d{30,}", t):
        v = int(t)
        nb = (v.bit_length() + 7) // 8
        views.append(("number", v.to_bytes(nb, "big")))
        # a fixed-width big-endian string may have had leading zero bytes
        wide = -(-nb // 32) * 32
        if wide != nb:
            views.append(("number, padded", v.to_bytes(wide, "big")))
    return views


def xor_pairs(folder):
    """C = Y xor S: when two files hold different-length blobs, XOR one against the start or the
    end of the other. A result only counts when it reads as text or holds a flag."""
    items = []
    for name in sorted(os.listdir(folder)):
        p = os.path.join(folder, name)
        if os.path.isfile(p) and 16 <= os.path.getsize(p) <= (1 << 20):
            for how, b in blob_views(open(p, "rb").read()):
                items.append((f"{name} ({how})", b))
    for (la, a), (lb, b) in itertools.combinations(items, 2):
        if la.split(" (")[0] == lb.split(" (")[0]:
            continue
        short, long_ = (a, b) if len(a) <= len(b) else (b, a)
        if len(short) < 16:
            continue
        for off in range(0, len(long_) - len(short) + 1):
            out = bytes(x ^ y for x, y in zip(short, long_[off : off + len(short)]))
            f = FLAG.search(out)
            if f or (len(out) >= 24 and readable(out)):
                say("PLAIN", f"{la} XOR {lb} from byte {off}: {out[:160]!r}")
                if f:
                    say("FLAG", f.group(0).decode("latin1"))
                break


def main():
    if len(sys.argv) < 2:
        print("usage: rsa_find.py TARGET")
        return 2
    target = os.path.abspath(sys.argv[1])
    folder = os.path.dirname(target)
    pairs, ciphers, blobs, _ = collect(folder, target)
    if not pairs:
        say("NOTE", "no RSA public key or modulus found next to the file")
        return 0
    plains = attack(pairs, ciphers)
    try:
        xor_pairs(folder)
    except Exception as ex:
        say("NOTE", f"pair XOR skipped: {ex}")
    if plains:
        try_keys(plains, blobs)
    else:
        say("NOTE", "none of the textbook attacks (small exponent, Hastad, shared prime, Fermat, small modulus) worked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
