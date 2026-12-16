#!/usr/bin/env python3
"""Offline helper for small crypto puzzles: discrete logarithms, DES weak keys, repeated AES blocks.

Usage: python3 -I crypto_find.py <abs target file>

Reads only the files in the target's own folder (text, at most 200 KB each). Never touches the
network. Output lines start with CRYPTO-NOTE, CRYPTO-PLAIN or CRYPTO-FLAG.
"""
import base64, binascii, os, re, signal, sys

FLAG = re.compile(rb"[A-Za-z0-9_]{2,20}\{[ -~]{3,120}?\}")


def note(kind, text):
    print(f"CRYPTO-{kind}: {text}")
    sys.stdout.flush()


def printable(b):
    return len(b) > 0 and sum(32 <= c < 127 or c in (9, 10, 13) for c in b) / len(b) > 0.9


def report(label, data):
    m = FLAG.search(data)
    if m:
        note("FLAG", m.group(0).decode("latin1"))
    elif printable(data):
        note("PLAIN", f"{label}: {data[:120].decode('latin1')}")


def folder_texts(target):
    d = os.path.dirname(target)
    out = []
    for f in sorted(os.listdir(d)):
        p = os.path.join(d, f)
        if os.path.isfile(p) and os.path.getsize(p) <= 200_000 and f != "challenge.json":
            try:
                out.append((f, open(p, "rb").read().decode("latin1")))
            except OSError:
                pass
    return out


def numbers(text):
    """name = number pairs, plus big numbers that follow '=' on a line talking about g, ** or pow."""
    named = {}
    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]{0,12})\s*[:=]\s*(0x[0-9a-fA-F]+|[0-9]{2,})\b", text):
        try:
            named.setdefault(m.group(1), int(m.group(2), 0))
        except ValueError:
            pass
    results = []
    for line in text.splitlines():
        if re.search(r"\*\*|pow|\^|mod", line):
            for m in re.finditer(r"=\s*([0-9]{8,})\b", line):
                results.append(int(m.group(1)))
    return named, results


class Timeout(Exception):
    pass


def alarm(_s, _f):
    raise Timeout()


def dlog(files):
    try:
        from sympy.ntheory import discrete_log, isprime
    except Exception as e:  # sympy missing
        note("NOTE", f"discrete log skipped: {e}")
        return
    seen = set()
    for fname, text in files:
        named, results = numbers(text)
        mods = [v for k, v in named.items() if k.lower() in ("p", "n", "mod", "modulus", "q") and v > 1000]
        gens = [v for k, v in named.items() if k.lower() in ("g", "base", "a") and v > 1]
        for p in mods:
            for g in gens:
                for y in results:
                    if (p, g, y) in seen or y >= p or y == p or y == g:
                        continue
                    seen.add((p, g, y))
                    signal.signal(signal.SIGALRM, alarm)
                    signal.alarm(90)
                    try:
                        x = discrete_log(p, y, g)
                    except Timeout:
                        note("NOTE", f"{fname}: discrete log mod a {len(str(p))}-digit {'prime' if isprime(p) else 'composite'} did not finish in 90 s")
                        continue
                    except Exception as e:
                        note("NOTE", f"{fname}: discrete log not solved ({type(e).__name__})")
                        continue
                    finally:
                        signal.alarm(0)
                    note("NOTE", f"{fname}: g^x = y (mod p) solved, x has {x.bit_length()} bits")
                    # x is the smallest solution; the secret may be x plus a multiple of the order.
                    for k in range(0, 4):
                        cand = x + k * (p - 1)
                        b = cand.to_bytes((cand.bit_length() + 7) // 8, "big")
                        report(f"x + {k}*(p-1)", b)
                    if x < 2 ** 40:
                        note("PLAIN", f"{fname}: the exponent is {x}")


def blobs(files):
    out = []
    for fname, text in files:
        for m in re.finditer(r"\b[0-9a-fA-F]{16,}\b", text):
            try:
                out.append((fname, binascii.unhexlify(m.group(0) if len(m.group(0)) % 2 == 0 else m.group(0)[:-1])))
            except Exception:
                pass
        for m in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", text):
            try:
                out.append((fname, base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4))))
            except Exception:
                pass
    return out


WEAK_DES = [
    "0101010101010101", "FEFEFEFEFEFEFEFE", "E0E0E0E0F1F1F1F1", "1F1F1F1F0E0E0E0E",
    "011F011F010E010E", "1F011F010E010E01", "01E001E001F101F1", "E001E001F101F101",
    "01FE01FE01FE01FE", "FE01FE01FE01FE01", "1FE01FE00EF10EF1", "E01FE01FF10EF10E",
    "01E01FE001F10EF1", "E001E01FF101F10E", "1FFE1FFE0EFE0EFE", "FE1FFE1FFE0EFE0E",
    "011F1F01010E0E01", "1F01011F0E01010E", "E0FEE0FEF1FEF1FE", "FEE0FEE0FEF1FEF1",
]


def weak_des(files):
    try:
        from Crypto.Cipher import DES
    except Exception:
        return
    tried = 0
    for fname, b in blobs(files):
        if len(b) < 16 or len(b) % 8:
            continue
        for k in WEAK_DES:
            key = bytes.fromhex(k)
            for iv in (None, b[:8]):
                try:
                    c = DES.new(key, DES.MODE_ECB) if iv is None else DES.new(key, DES.MODE_CBC, iv)
                    d = c.decrypt(b if iv is None else b[8:])
                except Exception:
                    continue
                tried += 1
                if FLAG.search(d) or (printable(d) and len(d) >= 16):
                    report(f"DES weak key {k} in {fname}", d)
    if tried:
        note("NOTE", f"tried the 4 weak and 12 semi-weak DES keys on {tried} candidate blocks")


def ecb_hint(files):
    for fname, b in blobs(files):
        if len(b) >= 32 and len(b) % 16 == 0:
            blocks = [b[i:i + 16] for i in range(0, len(b), 16)]
            if len(set(blocks)) < len(blocks):
                note("NOTE", f"{fname}: a {len(b)}-byte value repeats 16-byte blocks: it looks like AES in ECB mode (equal plaintext blocks give equal ciphertext blocks)")


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: crypto_find.py TARGET")
    files = folder_texts(os.path.abspath(sys.argv[1]))
    dlog(files)
    weak_des(files)
    ecb_hint(files)


if __name__ == "__main__":
    main()
