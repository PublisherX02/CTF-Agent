"""Break an encryption script without understanding it.

The script's own `encrypt(key, message)` is asked what every key byte does to every character. If
each piece of the ciphertext depends on one character and one key byte, the key then falls one
position at a time: try each value and keep the one whose column reads most like text. That fits
any repeating-key cipher, whatever arithmetic it uses inside. Whether it fits is tested first, on
random input, and said plainly when it does not.

This runs code from the challenge, so it needs --run, like starting the script itself.
"""

import ast
import contextlib
import io
import itertools
import math
import os
import random
import re
import shutil
import signal
import sys
import tempfile

LIMIT = 600
ALPHABET = [chr(c) for c in range(32, 127)] + ["\n"]
FLAG = re.compile(r"[A-Za-z0-9_]{2,16}\{[\x20-\x7a\x7c\x7e]{4,120}\}")
KEY_NAMES = re.compile(r"(?i)^(k|key\w*|\w*key|secret)$")
MESSAGE_NAMES = re.compile(r"(?i)^(m|msg\w*|message|ptxt|plain\w*|pt|text|data|s)$")
ENGLISH = dict(zip(" etaoinshrdlcumwfgypbvkjxqz", [
    18, 10.3, 7.5, 6.5, 6.2, 5.7, 5.7, 5.3, 5, 4.9, 3.5, 3.3, 2.3, 2.3, 2, 2, 1.8, 1.7, 1.7,
    1.6, 1.2, 0.8, 0.6, 0.12, 0.12, 0.08, 0.06]))


def weight(ch):
    """How ordinary a character is in text, as a log probability."""
    if ch in ENGLISH:
        p = ENGLISH[ch] / 100
    elif ch.lower() in ENGLISH:
        p = ENGLISH[ch.lower()] / 1500
    elif ch in "{}_.,'-!?0123456789\n":
        p = 0.003
    else:
        p = 0.0004
    return math.log(p)


def load(path):
    """The script's imports, functions, classes and constants, without running its main part."""
    tree = ast.parse(open(path, errors="replace").read())
    space = {"__name__": "ctfa_loaded", "__file__": path}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if re.search(r"\b(open|input|urandom|exit)\b", ast.dump(node)):
                continue
        elif not isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef)):
            continue
        try:
            exec(compile(ast.Module([node], []), path, "exec"), space)
        except Exception:
            pass
    return tree, space


def find_encrypt(tree):
    """(name, parameter names, key index, message index, other indexes)."""
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or "enc" not in node.name.lower():
            continue
        names = [a.arg for a in node.args.args]
        key = next((i for i, a in enumerate(names) if KEY_NAMES.match(a)), None)
        msg = next((i for i, a in enumerate(names) if i != key and MESSAGE_NAMES.match(a)), None)
        if key is not None and msg is not None and len(names) <= 3:
            return node.name, names, key, msg, [i for i in range(len(names)) if i not in (key, msg)]
    return None


def as_text(value):
    if isinstance(value, (bytes, bytearray)):
        return value.decode("latin1")
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return " ".join(str(v) for v in value)
    raise TypeError("not a text result")


KINDS = (bytes, lambda ks: "".join(map(chr, ks)), list)


class Cipher:
    def __init__(self, fn, count, key_at, msg_at, extra, kind, msg_kind):
        self.fn, self.count, self.key_at, self.msg_at = fn, count, key_at, msg_at
        self.extra, self.kind, self.msg_kind = extra, kind, msg_kind
        self.separator, self.width = None, None

    def run(self, keys, message):
        args = [None] * self.count
        args[self.key_at] = self.kind(keys)
        args[self.msg_at] = self.msg_kind(message)
        for i, v in self.extra.items():
            args[i] = v
        with contextlib.redirect_stdout(io.StringIO()):
            return as_text(self.fn(*args))

    def learn_shape(self):
        """How the output splits into one piece per character."""
        one, four = self.run([65], "a"), self.run([65], "abcd")
        for sep in (";", ",", "\n", " ", ":", "-", "|"):
            if sep in four and len(four.strip(sep).split(sep)) == 4:
                self.separator = sep
                return True
        if len(one) and len(four) == 4 * len(one):
            self.width = len(one)
            return True
        return False

    def pieces(self, text):
        if self.separator:
            return text.strip().strip(self.separator).split(self.separator)
        text = text.rstrip("\n")
        return [text[i:i + self.width] for i in range(0, len(text), self.width)]

    def book(self):
        """For each key value: which character each output piece stands for."""
        books = {}
        for k in range(256):
            try:
                got = self.pieces(self.run([k], "".join(ALPHABET)))
            except Exception:
                continue
            if len(got) == len(ALPHABET) and len(set(got)) == len(got):
                books[k] = dict(zip(got, ALPHABET))
        return books

    def positions_are_independent(self, books):
        usable = list(books)
        if not usable:
            return False
        rng = random.Random(1)
        for _ in range(3):
            key = [rng.choice(usable) for _ in range(3)]
            message = "".join(rng.choice(ALPHABET[:-1]) for _ in range(11))
            got = self.pieces(self.run(key, message))
            if len(got) != len(message):
                return False
            if any(books[key[i % 3]].get(p) != message[i] for i, p in enumerate(got)):
                return False
        return True


def solve_key(pieces, books, longest=40):
    """The repeating key whose decryption reads most like text."""
    memo, found = {}, []
    for size in range(1, min(longest, len(pieces)) + 1):
        key, total = [], 0.0
        for j in range(size):
            column = pieces[j::size]
            best = None
            for k, book in books.items():
                if all(p in book for p in column):
                    score = sum(weight(book[p]) for p in column)
                    if best is None or score > best[0]:
                        best = (score, k)
            if best is None:
                break
            total += best[0]
            key.append(best[1])
        else:
            memo[size] = key
            found.append((total / len(pieces), size))
    if not found:
        return None
    best = max(score for score, _ in found)
    # A multiple of the true length always scores a little higher: take the shortest near the top.
    size = min(size for score, size in found if score >= best - 0.2)
    key = memo[size]
    return key, "".join(books[key[i % size]][p] for i, p in enumerate(pieces))


def ciphertexts(folder, script):
    for name in sorted(os.listdir(folder)):
        p = os.path.join(folder, name)
        if name in (script, "description.txt", "challenge.json") or name.endswith((".py", ".pyc")):
            continue
        if os.path.isfile(p) and 0 < os.path.getsize(p) <= 200_000:
            data = open(p, "rb").read()
            if b"\x00" not in data:
                yield name, data.decode("latin1")


def attack(path, folder):
    tree, space = load(path)
    found = find_encrypt(tree)
    if not found:
        return
    name, params, key_at, msg_at, others = found
    fn = space.get(name)
    texts = list(ciphertexts(folder, os.path.basename(path)))
    if not callable(fn) or not texts or len(others) > 1:
        return
    extras = [{others[0]: v} for v in range(1, 9)] if others else [{}]
    fitted = False
    for extra, kind, msg_kind in itertools.product(extras, KINDS, (str, str.encode)):
        cipher = Cipher(fn, len(params), key_at, msg_at, extra, kind, msg_kind)
        try:
            if not cipher.learn_shape():
                continue
            books = cipher.book()
            if not cipher.positions_are_independent(books):
                continue
        except Exception:
            continue
        fitted = True
        print("BOX-NOTE: %s() changes one character at a time; solving its key by position" % name)
        for file_name, text in texts:
            solved = solve_key(cipher.pieces(text), books)
            if not solved:
                continue
            key, plain = solved
            print("BOX-NOTE: %s with a %d-byte key reads: %s" % (file_name, len(key), plain[:300]))
            for m in FLAG.finditer(plain):
                print("GATE-FLAG: %s  (the script's own encryption, solved position by position)" % m.group(0))
        return
    if not fitted:
        print("BOX-NOTE: %s() does not change one character at a time, so this method does not fit" % name)


def main():
    if "--native" not in sys.argv:
        print("BOX-NOTE: running the script's functions needs --run")
        return
    target = sys.argv[1]
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, lambda *_: sys.exit(print("BOX-NOTE: stopped after the time limit")))
        signal.alarm(LIMIT)
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "c")
        shutil.copytree(os.path.dirname(target), work, symlinks=True)
        sys.path.append(work)  # the script's own helper modules; after the standard library
        before = os.getcwd()
        os.chdir(work)
        try:
            attack(os.path.join(work, os.path.basename(target)), work)
        finally:
            os.chdir(before)


if __name__ == "__main__":
    main()
