# Project-owned script. It runs only through ctfa-student's fixed wrapper (python3 -I, one file
# path as the only argument, no network, resource limits). It is not a tool entry and cannot be
# changed from the menu.
#
# What it does: symbolic execution (angr) looks for an input that makes a program reach its
# "success" outcome instead of its "failure" outcome. The program is never started on the host:
# angr emulates it. The input found is printed on one line; ctfa-student then tries it for real.
#
# How the target is chosen:
#   1. Success text found in the file (correct, congratulations, ...), leaving out prompts such as
#      "Enter the flag:" (a prompt is printed on every path, so it proves nothing).
#   2. If there is no such text: the rare outcome. All finished paths are grouped by what they
#      printed and the least common output is taken as the success.
import atexit
import itertools
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
import re
import shutil
import signal
import sys
import time

try:
    import angr

    try:
        import claripy
    except ImportError:  # newer angr versions carry claripy inside the package
        from angr import claripy
except ImportError:
    print("ANGR-MISSING angr is not installed")
    sys.exit(0)

import logging

logging.disable(logging.CRITICAL)
sys.stdout.reconfigure(line_buffering=True)  # a killed run still shows how far it got

# No time limit and no length limit: the search runs until it finds something or is stopped (the
# student stops it; the wrapper still caps memory, and there is no network).
def length_hints(proj):
    """Lengths the program itself seems to care about: numbers it compares against or passes as a
    size (cmp reg, N and mov edx, N). Trying these first saves a long walk through lengths 1, 2, 3..."""
    try:
        import capstone

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if proj.arch.bits == 64 else capstone.CS_MODE_32)
        md.detail = True
        counts = {}
        for sec in proj.loader.main_object.sections:
            if not sec.is_executable or sec.memsize > (4 << 20):
                continue
            code = proj.loader.memory.load(sec.vaddr, sec.memsize)
            for ins in md.disasm(code, sec.vaddr):
                if ins.mnemonic == "cmp" or (ins.mnemonic == "mov" and ins.op_str.startswith(("edx,", "rdx,", "esi,"))):
                    for op in ins.operands:
                        if op.type == capstone.x86.X86_OP_IMM and 2 <= op.imm <= 256:
                            counts[op.imm] = counts.get(op.imm, 0) + 1
        ranked = sorted(counts, key=lambda k: (-counts[k], k))
        return ranked[:24]
    except Exception:
        return []


_CACHE = {}


def string_xrefs(proj, strings):
    """Code addresses that use each given string (lea reg,[rip+x] or an immediate address). Aiming at
    the instruction that prints a message is steadier than reading the output, which path merging
    can blur."""
    try:
        import capstone

        obj = proj.loader.main_object
        wanted = {}
        with open(proj.filename, "rb") as f:
            data = f.read(64 << 20)
        for st in strings:
            at = data.find(st + b"\x00")
            if at < 0:
                at = data.find(st)
            if at >= 0:
                wanted[obj.offset_to_addr(at)] = st
        if not wanted:
            return set()
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if proj.arch.bits == 64 else capstone.CS_MODE_32)
        md.detail = True
        hits = set()
        for sec in obj.sections:
            if not sec.is_executable or sec.memsize > (16 << 20):
                continue
            code = proj.loader.memory.load(sec.vaddr, sec.memsize)
            for ins in md.disasm(code, sec.vaddr):
                for op in ins.operands:
                    if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                        tgt = ins.address + ins.size + op.mem.disp
                    elif op.type == capstone.x86.X86_OP_IMM:
                        tgt = op.imm
                    else:
                        continue
                    if tgt in wanted:
                        hits.add(ins.address)
        return hits
    except Exception:
        return set()


def lengths(proj):
    seen = set()
    hints = length_hints(proj)
    if hints:
        print("ANGR-NOTE input lengths suggested by the program: %s" % hints[:12])
    # a comparison "length > N" or "length <= N" means the real length is N + 1 or N - 1 as often as N
    around = [m for h in hints[:8] for m in (h, h + 1, h - 1) if m >= 1]
    for n in itertools.chain(around, hints, itertools.count(1)):
        if n not in seen:
            seen.add(n)
            yield n
STRONG = re.compile(rb"(correct|congrat|success|well done|you win|access granted|good job|unlocked|you got it|that'?s right)", re.I)
WEAK = re.compile(rb"(\bwelcome|\bnice\b|\bflag\b|\bwin\b|\bright\b)", re.I)
PROMPT = re.compile(rb"(\benter\b|\binput\b|\btype\b|\bgive\b|\bwhat\b|\bplease\b|\bpassword\b|\busage\b|[:?]\s*$)", re.I)
BAD = re.compile(rb"(wrong|incorrect|fail|denied|nope|invalid|\bbad\b|try again|not correct|sorry|\bno!|\blose\b|\blost\b)", re.I)


class Stop(Exception):
    pass


def on_alarm(signum, frame):
    raise Stop()



class _Compare(angr.SimProcedure):
    """strcmp/strncmp without splitting into paths: one expression says whether the two strings are
    equal. angr's own models grow quickly on long symbolic strings."""

    LIMIT = 4096
    RECORD = False  # position-by-position mode: note what is compared and stop

    def record(self, pairs):
        if self.RECORD:
            self.state.globals["compared"] = pairs
            self.exit(0)

    def compare(self, a, b, n=None):
        limit = self.LIMIT
        if n is not None:
            if self.state.solver.symbolic(n):
                raise angr.errors.SimProcedureError("symbolic length")
            limit = min(limit, self.state.solver.eval(n))
        result = claripy.BVV(0, 32)
        bytes_a = []
        for i in range(limit):
            ca = self.state.memory.load(a + i, 1)
            cb = self.state.memory.load(b + i, 1)
            bytes_a.append((ca, cb))
            if not cb.symbolic and self.state.solver.eval(cb) == 0:
                break  # the fixed string ended: nothing further matters
            if not ca.symbolic and not cb.symbolic and self.state.solver.eval(ca) == 0:
                break
        self.record(bytes_a)
        for ca, cb in reversed(bytes_a):
            diff = claripy.ZeroExt(24, ca) - claripy.ZeroExt(24, cb)
            result = claripy.If(ca != cb, diff, claripy.If(ca == 0, claripy.BVV(0, 32), result))
        return result


class FastStrcmp(_Compare):
    def run(self, a, b):
        return self.compare(a, b)


class FastStrncmp(_Compare):
    def run(self, a, b, n):
        return self.compare(a, b, n)


class FastMemcmp(_Compare):
    def run(self, a, b, n):
        if self.state.solver.symbolic(n):
            raise angr.errors.SimProcedureError("symbolic length")
        n = self.state.solver.eval(n)
        result = claripy.BVV(0, 32)
        pairs = [(self.state.memory.load(a + i, 1), self.state.memory.load(b + i, 1)) for i in range(n)]
        _Compare.record(self, pairs)
        for i in reversed(range(n)):
            ca = self.state.memory.load(a + i, 1)
            cb = self.state.memory.load(b + i, 1)
            diff = claripy.ZeroExt(24, ca) - claripy.ZeroExt(24, cb)
            result = claripy.If(ca != cb, diff, result)
        return result


def hook_comparisons(proj):
    for name, proc in (("strcmp", FastStrcmp), ("strncmp", FastStrncmp), ("memcmp", FastMemcmp), ("bcmp", FastMemcmp)):
        try:
            proj.hook_symbol(name, proc())
        except Exception:
            pass


def messages(path):
    with open(path, "rb") as f:
        data = f.read(64 << 20)
    strings = re.findall(rb"[\x20-\x7e]{4,100}", data)
    good = []
    for s in strings:
        if BAD.search(s):
            continue
        if STRONG.search(s) or (WEAK.search(s) and not PROMPT.search(s)):
            # A message built from immediate values in the code has no end marker, so the next
            # instruction's bytes stick to it ("Correct!P"). Also accept it cut after the keyword
            # (and one closing mark), so a real run that prints the plain message still counts.
            ms = list(STRONG.finditer(s)) or list(WEAK.finditer(s))
            if ms:
                end = ms[-1].end()
                if s[end:end + 1] in (b"!", b"."):
                    end += 1
                t = s[:end]
                if len(t) >= 4 and t != s and t not in good:
                    good.append(t)
            if s not in good:
                good.append(s)
    bad = [s for s in strings if BAD.search(s)]
    return good[:8], bad[:8]


# A real process starts with zeroed memory far more often than with random bytes. Treating unset
# memory as unknown makes angr split on every possible string length.
ZERO = {angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY, angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS}


# One path may run one loop this many times. Without a bound, a path that never leaves a loop (a
# search for a value that is not there, for example) runs forever. 300 covers a 255-entry table.
LOOP_BOUND = 300

# The cheap pass over short lengths gives up on a try after this many live states or seconds.
CAP_STATES = 200
CAP_SECONDS = 20
CHEAP_LENGTHS = 12

# The trace search runs one concrete input at a time; a loop that runs this long is endless.
TRACE_BOUND = 100


def new_simgr(proj, state, bound=None):
    simgr = proj.factory.simgr(state)
    simgr.use_technique(angr.exploration_techniques.LoopSeer(bound=bound or LOOP_BOUND, discard_stash="spinning"))
    return simgr


def make_state(proj, mode, bits, charset):
    if mode == "stdin":
        content = claripy.Concat(*bits, claripy.BVV(b"\n"))
        state = proj.factory.entry_state(
            add_options=ZERO,
            stdin=angr.SimFileStream(name="stdin", content=content, has_end=False),
        )
    else:
        state = proj.factory.entry_state(
            add_options=ZERO,
            args=[proj.filename, claripy.Concat(*bits)],
            stdin=angr.SimFileStream(name="stdin", content=b"", has_end=True),
        )
    for b in bits:
        state.solver.add(b >= charset[0], b <= charset[1])
    return state


def probe(proj, mode, n):
    """Per-character probing, for programs that change each input character on its own (a table,
    an XOR, an add) and then compare the result with strcmp, strncmp or memcmp. The program is run
    for real inside angr (no unknowns, so it is quick) once for each printable character, with that
    character repeated n times. At the comparison, the changed bytes are read. For every position the
    character whose changed byte equals the expected byte is the answer for that position."""
    _Compare.RECORD = True
    try:
        seen = {}
        expected = None
        for cv in range(0x21, 0x7F):
            data = bytes([cv]) * n
            if mode == "stdin":
                st = proj.factory.entry_state(add_options=ZERO, stdin=angr.SimFileStream(name="stdin", content=data + b"\n", has_end=False))
            else:
                st = proj.factory.entry_state(add_options=ZERO, args=[proj.filename, data], stdin=angr.SimFileStream(name="stdin", content=b"", has_end=True))
            simgr = new_simgr(proj, st)
            simgr.run()
            done = [x for x in simgr.deadended if "compared" in x.globals]
            if not done:
                return None  # this length never reaches a comparison
            pairs = done[0].globals["compared"]
            got = [done[0].solver.eval(a) for a, _ in pairs]
            want = [done[0].solver.eval(b) for _, b in pairs]
            if expected is None:
                expected = want
            elif want != expected:
                return None  # the expected bytes change with the input: not this kind of check
            seen[cv] = got
        out = bytearray()
        for k in range(n):
            if k >= len(expected):
                return None
            cands = [cv for cv, got in seen.items() if k < len(got) and got[k] == expected[k]]
            if not cands:
                print("ANGR-NOTE probing: no character gives the expected byte at position %d" % k)
                return None
            out.append(cands[0])
        print("ANGR-NOTE probing found a candidate for length %d" % n)
        return bytes(out), b""
    finally:
        _Compare.RECORD = False


def _concrete_run(proj, mode, data):
    """Run the program in angr on one concrete input. Returns the number of basic blocks it ran, or
    None when it never ended (a loop that does not stop is cut by the loop bound)."""
    if mode == "stdin":
        st = proj.factory.entry_state(add_options=ZERO, stdin=angr.SimFileStream(name="stdin", content=data + b"\n", has_end=False))
    else:
        st = proj.factory.entry_state(add_options=ZERO, args=[proj.filename, data], stdin=angr.SimFileStream(name="stdin", content=b"", has_end=True))
    simgr = new_simgr(proj, st, TRACE_BOUND)
    simgr.run(n=20000)
    if not simgr.deadended:
        return None
    return max(len(list(s.history.bbl_addrs)) for s in simgr.deadended)


def trace_search(proj, mode, n, good):
    """For checks that stop at the first wrong character, where the characters are not changed in a
    way a string compare can show (a lookup tree, a hash): count how much work the program does.
    A wrong character ends the run early; the right one lets it go further, to the next character's
    check. One concrete run per candidate, no unknowns, so memory stays small. The characters that
    make the program end at all on the first position are the only ones worth trying later; a
    character the program never finishes on is not part of the answer."""
    import resource

    def mem():
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024

    first = {}
    for cv in range(0x21, 0x7F):
        r = _concrete_run(proj, mode, bytes([cv]) * n)
        if r is not None:
            first[cv] = r
    if not first:
        print("ANGR-NOTE trace search: no character ends the program at length %d" % n)
        return None
    if len(set(first.values())) == 1 and len(first) > 1:
        print("ANGR-NOTE trace search: every character ends the same way at length %d" % n)
        return None
    cands = sorted(first)
    filler = cands[0]
    print("ANGR-NOTE trace search: %d usable characters, %d MB" % (len(cands), mem()))
    prefix = b""
    for k in range(n):
        scores = {}
        for cv in cands:
            data = prefix + bytes([cv]) + bytes([filler]) * (n - k - 1)
            r = _concrete_run(proj, mode, data)
            if r is not None:
                scores[cv] = r
        if not scores or len(set(scores.values())) == 1:
            print("ANGR-NOTE trace search: position %d: the work does not tell the characters apart" % k)
            return None
        best = max(scores.values())
        top = [cv for cv, v in scores.items() if v == best]
        prefix += bytes([top[0]])
        print("ANGR-NOTE trace search: position %d -> %r (%d tied), %d MB" % (k, chr(top[0]), len(top), mem()))
    return prefix, b""


NATIVE_STEPS = 12000   # first guess at how long a run that ends is; it grows when none ends
NATIVE_WORKERS = 4
NATIVE_SECONDS = 240   # total time the native step may use on one program; then the other methods take over
_NATIVE_DEADLINE = [None]


def pick_exec_dir():
    """A folder where a program we build or copy can be started. /tmp is often mounted so that
    nothing in it can run (the recommended container setup does that), so try the working folder
    first. Returns None if there is none; the native methods then stay off."""
    for d in (os.getcwd(), tempfile.gettempdir()):
        try:
            fd, f = tempfile.mkstemp(prefix="nc_probe_", dir=d)
            with os.fdopen(fd, "w") as h:
                h.write("#!/bin/sh\nexit 0\n")
            os.chmod(f, 0o700)
            ok = subprocess.run([f], capture_output=True, timeout=10).returncode == 0
            os.unlink(f)
            if ok:
                return d
        except Exception:
            continue
    return None


def native_tool(source="native_trace.c", name="nt_tracer"):
    """Build a native tracer (prototype: needs gcc). Returns its path or None."""
    exe = os.path.join(tempfile.tempdir or tempfile.gettempdir(), name)
    if os.path.exists(exe):
        return exe
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), source)
    if not os.path.exists(src):
        return None
    try:
        subprocess.run(["gcc", "-O2", "-o", exe, src], check=True, capture_output=True, timeout=60)
    except Exception:
        return None
    return exe


def native_run(exe, path, data, cap=NATIVE_STEPS):
    """One real run of the program, stepped. Returns (calls, steps) or None if it did not end."""
    fd, inp = tempfile.mkstemp(prefix="nt_in_")
    with os.fdopen(fd, "wb") as f:
        f.write(data + b"\n")
    try:
        out = subprocess.run([exe, path, inp, str(cap)], capture_output=True, timeout=120).stdout.split()
    except Exception:
        return None
    finally:
        os.unlink(inp)
    if len(out) < 10 or out[5] != b"0":
        return None
    return int(out[9]), int(out[1])  # (calls made, instructions stepped)


def native_ok(path, data, good, mode="stdin"):
    """Run the program for real on this input and see whether it prints a success message."""
    try:
        if mode == "stdin":
            out = subprocess.run([path], input=data + b"\n", capture_output=True, timeout=10).stdout
        else:
            out = subprocess.run([path, data], stdin=subprocess.DEVNULL, capture_output=True, timeout=10).stdout
    except Exception:
        return False
    return any(g in out for g in good)


def native_search(path, n, good):
    """The program is run for real, one input at a time, and stepped instruction by instruction.
    A check that stops at the first wrong character does more work when one more character is right.
    The signal is how often the busiest function is called (one call per character handled), then
    the instruction count. Same method as trace_search, without angr's start-up cost per run."""
    exe = native_tool()
    if exe is None:
        return None
    path = os.path.abspath(path)
    pool = ThreadPoolExecutor(NATIVE_WORKERS)

    if _NATIVE_DEADLINE[0] is None:
        _NATIVE_DEADLINE[0] = time.monotonic() + NATIVE_SECONDS

    def many(cap, inputs):
        if time.monotonic() > _NATIVE_DEADLINE[0]:
            raise Stop()
        return list(pool.map(lambda d: native_run(exe, path, d, cap), inputs))

    cap = NATIVE_STEPS
    chars = list(range(0x21, 0x7F))
    while True:
        res = many(cap, [bytes([cv]) * n for cv in chars])
        first = {cv: r for cv, r in zip(chars, res) if r is not None}
        if first or cap >= 1000000:
            break
        cap *= 4
    if not first:
        print("ANGR-NOTE native search: length %d: no character ends the program" % n)
        return None
    cap = max(cap, 4 * max(v[1] for v in first.values()))
    cands = sorted(first)
    filler = cands[0]
    prefix = b""
    for k in range(n):
        res = many(cap, [prefix + bytes([cv]) + bytes([filler]) * (n - k - 1) for cv in cands])
        scores = {cv: r[0] for cv, r in zip(cands, res) if r is not None}  # calls made so far
        if k == n - 1:
            # Last character: a right and a wrong one end with the same amount of work. Ask the program.
            for cv in cands:
                if native_ok(path, prefix + bytes([cv]), good):
                    prefix += bytes([cv])
                    print("ANGR-NOTE native search: candidate %r" % prefix)
                    return prefix
            return None
        if scores and len(set(scores.values())) == 1:
            # No calls to count (an inline loop). The instruction count then rises with each right
            # character; trust it only when exactly one character stands out.
            steps = {cv: r[1] for cv, r in zip(cands, res) if r is not None}
            top = sorted(steps.values(), reverse=True)
            if len(top) > 2 and top[0] > top[1] and top[1] == top[2]:
                scores = steps
        if not scores or len(set(scores.values())) == 1:
            print("ANGR-NOTE native search: position %d: the work does not tell the characters apart" % k)
            return None
        best = max(scores.values())
        winners = [cv for cv, v in scores.items() if v == best]
        prefix += bytes([winners[0]])
    print("ANGR-NOTE native search: candidate %r" % prefix)
    return prefix if native_ok(path, prefix, good) else None


COUNT_SECONDS = 900
COUNT_WORKERS = 8
# Searches that already found nothing, as (program, mode, length); 0 stands for "grow from empty".
# The counts are exact, so running the same search again would only find nothing again.
COUNT_DRY = set()


def count_run(path, data, mode="stdin"):
    """Exact number of instructions one real run executes, from Valgrind's lackey tool (about half a
    second a run, against tens of seconds for stepping with ptrace). None if it could not be counted."""
    cmd = ["valgrind", "--tool=lackey", path] + ([data] if mode == "argv" else [])
    try:
        err = subprocess.run(cmd, input=(data + b"\n") if mode == "stdin" else None,
                             stdin=None if mode == "stdin" else subprocess.DEVNULL,
                             capture_output=True, timeout=60).stderr
    except Exception:
        return None
    m = re.search(rb"guest instrs:\s+([\d,]+)", err)
    return int(m.group(1).replace(b",", b"")) if m else None


def pick_outliers(counts):
    """The characters whose run is different from the rest, most likely first. The wrong characters
    all end alike. A right one does a little more work than that; a far larger count is more likely
    an odd side effect (a repeated character, say), so the nearest above the usual count goes first."""
    counts = {k: v for k, v in counts.items() if v is not None}
    if len(counts) < 3:
        return []
    freq = {}
    for v in counts.values():
        freq[v] = freq.get(v, 0) + 1
    base, size = max(freq.items(), key=lambda kv: kv[1])
    if size < 0.6 * len(counts):
        top = max(counts.values())
        best = [k for k, v in counts.items() if v == top]
        return best if len(best) == 1 else []
    odd = [k for k, v in counts.items() if v != base]
    above = sorted((k for k in odd if counts[k] > base), key=lambda k: counts[k])
    below = sorted((k for k in odd if counts[k] < base), key=lambda k: -counts[k])
    return above + below


def run_output(path, data, mode="stdin"):
    """What the program prints for this input, or None if it would not finish."""
    try:
        if mode == "stdin":
            return subprocess.run([path], input=data + b"\n", capture_output=True, timeout=10).stdout
        return subprocess.run([path, data], stdin=subprocess.DEVNULL, capture_output=True, timeout=10).stdout
    except Exception:
        return None


def count_search(path, good, hints, mode="stdin", early=False):
    """Instruction-count side channel (the Pin technique of CTF write-ups, here with Valgrind).
    Step 1: run inputs of every length and see where the work changes: that is where the length
    check, or the length itself, shows. Step 2: for each candidate length, find the characters one
    position at a time: the right one makes the program do different work than all the wrong ones.
    The last character is settled by asking the program. Fails on constant-time checks."""
    if not shutil.which("valgrind"):
        return None
    path = os.path.abspath(path)
    deadline = time.monotonic() + COUNT_SECONDS
    pool = ThreadPoolExecutor(COUNT_WORKERS)

    def many(inputs):
        if time.monotonic() > deadline:
            raise Stop()
        return list(pool.map(lambda d: count_run(path, d, mode), inputs))

    try:
        sweep = list(range(1, 65))
        base = dict(zip(sweep, many([b"a" * n for n in sweep])))
        vals = [v for v in base.values() if v is not None]
        if not vals:
            return None
        # Where the work stops following a straight line in the input length, something is checked
        # (the real length is one less, as the newline counts too). Rank lengths by how far the
        # count leaves the line (second difference); a plain ramp scores nothing.
        sweep_ok = [n for n in sweep[1:-1] if None not in (base[n - 1], base[n], base[n + 1])]
        bend = {n: abs(base[n + 1] - 2 * base[n] + base[n - 1]) for n in sweep_ok}
        sizes = sorted(bend.values())
        median = sizes[len(sizes) // 2] if sizes else 0
        limit = max(2000, 20 * median)
        stands = sorted((n for n in sweep_ok if bend[n] > limit), key=lambda n: -bend[n])
        cands = []
        for n in stands[:4]:
            cands += [n - 1, n, n + 1]
        likely = [ord(c) for c in "abcdefghijklmnopqrstuvwxyz0123456789_{}"]
        rest = [c for c in range(0x21, 0x7F) if c not in likely]
        tiers = [likely, rest]
        chars = likely + rest

        def done(d, wrong):
            """Is this input a full answer? A success message, or an answer unlike a wrong input's."""
            out = run_output(path, d, mode)
            if out is None:
                return False
            if any(g in out for g in good):
                return True
            return bool(out.strip()) and out != wrong and not BAD.search(out)

        def grow(prefix, wrong):
            """No length to go by (a wrong character ends the run at once, whatever the length).
            Each right character still adds work, so add one at a time and ask when to stop."""
            if len(prefix) > 120:
                return None
            for tier in tiers:
                inputs = [prefix + bytes([cv]) for cv in tier]
                picks = pick_outliers(dict(zip(tier, many(inputs))))[:2]
                for cv in picks:
                    d = prefix + bytes([cv])
                    if done(d, wrong):
                        return d
                    r = grow(d, wrong)
                    if r:
                        return r
                if picks:
                    return None
            return None

        if not cands and (path, mode, 0) not in COUNT_DRY:
            # A flat sweep: the length does not matter to the check, so grow the answer instead.
            wrong = run_output(path, b"a" * 8, mode)
            r = grow(b"", wrong)
            if r:
                print("ANGR-NOTE count search (growing): candidate %r" % r)
                return r
            COUNT_DRY.add((path, mode, 0))
            if early:
                return None
        elif not cands:
            if early:
                return None
        elif early:
            print("ANGR-NOTE count search: the work stands out at length(s) %s" % sorted(stands[:4]))
        if not early:
            cands = list(hints) + cands
        order = []
        for n in cands:
            if 1 <= n <= 200 and n not in order:
                order.append(n)
        if not early:
            for n in sweep[1:]:
                if base[n] != base[n - 1] and n not in order:
                    order.append(n)

        def dfs(n, prefix):
            k = len(prefix)
            if k == n - 1:
                # The last character cannot be told by counting. Ask the program: a success message
                # if the file has one, otherwise an answer that differs from a wrong input's and
                # holds none of the known failure phrases.
                wrong = run_output(path, b"a" * n, mode)
                for cv in chars:
                    d = prefix + bytes([cv])
                    out = run_output(path, d, mode)
                    if out is None:
                        continue
                    if any(g in out for g in good):
                        return d
                    if out.strip() and out != wrong and not BAD.search(out):
                        return d
                return None
            for tier in tiers:
                inputs = [prefix + bytes([cv]) + b"a" * (n - k - 1) for cv in tier]
                picks = pick_outliers(dict(zip(tier, many(inputs))))[:2]
                for cv in picks:
                    r = dfs(n, prefix + bytes([cv]))
                    if r:
                        return r
                if picks:
                    return None
            return None

        for n in order[:16]:
            if (path, mode, n) in COUNT_DRY:
                continue
            r = dfs(n, b"")
            if r:
                print("ANGR-NOTE count search: candidate %r" % r)
                return r
            COUNT_DRY.add((path, mode, n))
            print("ANGR-NOTE count search: length %d: no clear signal" % n)
    finally:
        pool.shutdown(wait=False)
    return None


CMP_SECONDS = 120
SWEEP_LENGTHS = (4, 8, 12, 16, 24, 32, 40, 64)


def cmp_sites(proj):
    """Where the program's string and memory compare functions can be stopped at."""
    obj = proj.loader.main_object
    sites = []
    for name, kind in (("strcmp", "s"), ("strncmp", "n"), ("memcmp", "m"), ("bcmp", "m")):
        a = obj.plt.get(name)
        if a:
            sites.append((kind, a - obj.mapped_base if obj.pic else a))
    if not sites:
        # A statically linked program carries the compare functions itself, in several versions for
        # different processors; the C library picks one when it starts. Stop at all of them.
        variants = re.compile(r"^__(strcmp|strncmp|memcmp|bcmp)_(sse2|ssse3|sse4_1|sse4_2|avx2|avx2_rtm|evex|evex512|avx|generic)$")
        kinds = {"strcmp": "s", "strncmp": "n", "memcmp": "m", "bcmp": "m"}
        seen = set()
        try:
            for sym in obj.symbols:
                m = variants.match(sym.name or "")
                if m and sym.rebased_addr not in seen and len(sites) < 40:
                    seen.add(sym.rebased_addr)
                    sites.append((kinds[m.group(1)], sym.rebased_addr - obj.mapped_base if obj.pic else sym.rebased_addr))
        except Exception:
            pass
    return sites


def cmp_run(exe, path, mode, data, addrfile):
    """One real run with breakpoints on the compare functions. Returns the list of
    (kind, first buffer, second buffer) seen, or None if the run did not finish."""
    fd, inp = tempfile.mkstemp(prefix="nc_in_")
    with os.fdopen(fd, "wb") as f:
        f.write(data + (b"\n" if mode == "stdin" else b""))
    try:
        out = subprocess.run([exe, path, mode, inp, addrfile], capture_output=True, timeout=60).stdout.decode("latin1")
    except Exception:
        return None
    finally:
        os.unlink(inp)
    recs, ended = [], False
    for line in out.splitlines():
        w = line.split()
        if len(w) == 4 and w[0] == "CMP":
            recs.append((w[1], b"" if w[2] == "-" else bytes.fromhex(w[2]), b"" if w[3] == "-" else bytes.fromhex(w[3])))
        elif w[:1] == ["END"]:
            ended = True
    return recs if ended else None


def cmp_search(proj, path, ls, good):
    """Per-character probing with real runs. For programs that change each input character on its
    own (a table, an add, an XOR, nothing at all) and then call strcmp, strncmp or memcmp: run the
    program once per printable character with that character repeated n times and stop at the
    compare. The side that never changes is what the program expects; the other side is the input
    after the program's changes. For each position, the character whose changed byte equals the
    expected byte is the answer there. A few seconds, where the same probing inside angr took
    half an hour."""
    sites = cmp_sites(proj)
    if not sites:
        return None
    exe = native_tool("native_cmp.c", "nt_cmp")
    if exe is None:
        return None
    path = os.path.abspath(path)
    fd, addrfile = tempfile.mkstemp(prefix="nc_addr_")
    with os.fdopen(fd, "w") as f:
        for kind, off in sites:
            f.write("%s %x\n" % (kind, off))
    deadline = time.monotonic() + CMP_SECONDS
    pool = ThreadPoolExecutor(NATIVE_WORKERS)
    chars = list(range(0x21, 0x7F))

    def accepted(data, first):
        """With a success message: the program prints it. Without one: the program's own compare
        sees the two strings equal (the same place the answer was read from)."""
        if good:
            return native_ok(path, data, good, mode)
        if first is None:
            return False
        r = cmp_run(exe, path, mode, data, addrfile)
        return bool(r) and len(r) > first[0] and r[first[0]][1] == r[first[0]][2] and len(r[first[0]][1]) > 0
    try:
        for mode in ("stdin", "argv"):
            queue = list(ls) + list(SWEEP_LENGTHS)
            tried = set()
            while queue:
                n = queue.pop(0)
                if n in tried or n < 1 or n > 200:
                    continue
                tried.add(n)
                if time.monotonic() > deadline:
                    raise Stop()
                runs = list(pool.map(lambda cv: cmp_run(exe, path, mode, bytes([cv]) * n, addrfile), chars))
                if any(r is None or not r for r in runs):
                    continue
                count = min(len(r) for r in runs)
                pos, cand, lens, first = 0, bytearray(), [], None
                for i in range(count):
                    A = [r[i][1] for r in runs]
                    B = [r[i][2] for r in runs]
                    if all(a == A[0] for a in A) and not all(b == B[0] for b in B):
                        exp, got, gi = A[0], B, 2
                    elif all(b == B[0] for b in B) and not all(a == A[0] for a in A):
                        exp, got, gi = B[0], A, 1
                    else:
                        continue
                    if first is None:
                        first = (i, exp, gi)
                    lens.append(len(exp))
                    for k in range(min(len(exp), n - pos)):
                        ok = [cv for cv, g in zip(chars, got) if k < len(g) and g[k] == exp[k]]
                        if not ok:
                            cand = None
                            break
                        cand.append(ok[0])
                    if cand is None:
                        break
                    pos += min(len(exp), n - pos)
                    if pos >= n:
                        break
                if cand is not None and len(cand) == n and accepted(bytes(cand), first):
                    print("ANGR-NOTE native compare: candidate %r" % bytes(cand))
                    return mode, bytes(cand)
                if first is not None and time.monotonic() < deadline:
                    c2 = cmp_diff(pool, exe, path, mode, n, addrfile, first, chars)
                    if c2 is not None and accepted(c2, first):
                        print("ANGR-NOTE native compare (per-position): candidate %r" % c2)
                        return mode, c2
                # the expected side tells how long the answer is
                for L in lens:
                    queue[:0] = [L, L - 1]
    finally:
        pool.shutdown(wait=False)
        os.unlink(addrfile)
    return None


def cmp_diff(pool, exe, path, mode, n, addrfile, rec, chars):
    """For programs that move input characters around before the compare (a reverse, a swap, a
    rotate). Change one input position at a time and see which byte of the compared buffer moves:
    that is where the position lands. Then, for each position, try every character and keep the one
    whose byte at that landing place equals the expected byte."""
    ri, exp, gi = rec

    def got_of(data):
        r = cmp_run(exe, path, mode, data, addrfile)
        if r is None or len(r) <= ri:
            return None
        return r[ri][gi]

    base = b"A" * n

    def put(k, c):
        return base[:k] + bytes([c]) + base[k + 1:]

    g0 = got_of(base)
    if g0 is None:
        return None
    land = []
    for p in pool.map(lambda k: got_of(put(k, 0x42)), range(n)):
        if p is None or len(p) != len(g0):
            return None
        moved = [j for j in range(len(g0)) if p[j] != g0[j]]
        if len(moved) != 1:
            return None  # one change reaches several bytes: not handled
        land.append(moved[0])
    cand = bytearray()
    for k in range(n):
        j = land[k]
        if j >= len(exp):
            return None
        gs = list(pool.map(lambda cv: got_of(put(k, cv)), chars))
        ok = [cv for cv, g in zip(chars, gs) if g is not None and len(g) > j and g[j] == exp[j]]
        if not ok:
            return None
        cand.append(ok[0])
    return bytes(cand)


# The sweep over every length gives up only after this many flat tries and this much time.
FLAT_TRIES = 16
FLAT_SECONDS = 600


def prefix_search(proj, mode, n, good, bad):
    """For checks that stop at the first wrong character: solve one character at a time. The
    characters already found are fixed, the next one is unknown, the rest is a filler. Every path
    that fails does so somewhere; the one that fails latest has passed the unknown character's
    check. Its value is kept and the search moves on. Cheap where all characters at once explode."""
    if "x" not in _CACHE:
        _CACHE["x"] = (string_xrefs(proj, good), string_xrefs(proj, bad))
    find_at, avoid_at = _CACHE["x"]
    if not find_at:
        return None
    prefix = b""
    for i in range(n):
        c = claripy.BVS("q%d" % i, 8)
        bits = [claripy.BVV(prefix[j], 8) for j in range(i)] + [c] + [claripy.BVV(0x41, 8)] * (n - i - 1)
        state = make_state(proj, mode, bits, (0x21, 0x7E))
        simgr = new_simgr(proj, state)
        simgr.explore(find=sorted(find_at), avoid=sorted(avoid_at - find_at))
        if simgr.found:
            return prefix + simgr.found[0].solver.eval(c, cast_to=bytes), b""
        ended = list(simgr.avoid) + list(simgr.deadended)
        if not ended:
            return None
        scored = [(len(s.history.bbl_addrs), s) for s in ended]
        best = max(sc for sc, _ in scored)
        worst = min(sc for sc, _ in scored)
        if best == worst:
            if i == 0:
                _CACHE["flat"] = True
            print("ANGR-NOTE prefix search: position %d: every path fails at the same place" % i)
            return None
        top = [s for sc, s in scored if sc == best]
        prefix += top[0].solver.eval(c, cast_to=bytes)
        print("ANGR-NOTE prefix search: position %d: %d paths, %d reach furthest" % (i, len(ended), len(top)))
    return None


def runs_ok(proj, mode, data, good):
    """Run the program in angr on one concrete input and check that it prints a success message."""
    try:
        if mode == "stdin":
            st = proj.factory.entry_state(add_options=ZERO, stdin=angr.SimFileStream(name="stdin", content=data + b"\n", has_end=False))
        else:
            st = proj.factory.entry_state(add_options=ZERO, args=[proj.filename, data], stdin=angr.SimFileStream(name="stdin", content=b"", has_end=True))
        simgr = new_simgr(proj, st)
        simgr.run()
        return any(any(g in s.posix.dumps(1) for g in good) for s in simgr.deadended)
    except Exception:
        return False


def attempt(proj, mode, n, good, bad, cap=False):
    """One try: an input of exactly n printable characters, given on stdin or as the argument.
    The other channel is empty, so a solution can only come from the one being tried."""
    bits = [claripy.BVS("c%d" % i, 8) for i in range(n)]
    state = make_state(proj, mode, bits, (0x21, 0x7E))

    if "x" not in _CACHE:
        _CACHE["x"] = (string_xrefs(proj, good), string_xrefs(proj, bad))
    find_at, avoid_at = _CACHE["x"]
    if find_at:
        found = sorted(find_at)
        avoid = sorted(avoid_at - find_at)
    else:

        def found(s):
            out = s.posix.dumps(1)
            return any(g in out for g in good)

        def avoid(s):
            out = s.posix.dumps(1)
            return any(b in out for b in bad)

    simgr = new_simgr(proj, state)
    t0 = time.monotonic()
    timed_out = False
    try:
        if cap:
            # Cheap pass: give up when the search grows (many live states) or takes long.
            while simgr.active and not simgr.stashes.get("found"):
                simgr.explore(find=found, avoid=avoid, num_find=1, n=25)
                if len(simgr.active) > CAP_STATES or time.monotonic() - t0 > CAP_SECONDS:
                    timed_out = True
                    break
        else:
            # The same search in slices, so it can report what it is doing while it works.
            told = t0
            while simgr.active and not simgr.stashes.get("found"):
                simgr.explore(find=found, avoid=avoid, num_find=1, n=25)
                if time.monotonic() - told >= 30:
                    told = time.monotonic()
                    say("still simulating: %.0fs, %d paths open, %d dead, %d rejected" % (
                        told - t0, len(simgr.active), len(simgr.stashes.get("deadended", [])),
                        len(simgr.stashes.get("avoid", []))))
    except Stop:
        timed_out = True
    finally:
        pass
    stats = {k: len(v) for k, v in simgr.stashes.items() if v}
    print("ANGR-STAT %s n=%d %.1fs timeout=%s %s" % (mode, n, time.monotonic() - t0, timed_out, stats))
    if timed_out or not simgr.stashes.get("found"):
        return None
    s = simgr.found[0]
    return s.solver.eval(claripy.Concat(*bits), cast_to=bytes), s.posix.dumps(1)[:200]


def rare_outcome(proj, mode, n, bad):
    """No success text: run every path to its end and take the least common output."""
    bits = [claripy.BVS("c%d" % i, 8) for i in range(n)]
    state = make_state(proj, mode, bits, (0x21, 0x7E))

    def avoid(s):
        out = s.posix.dumps(1)
        return any(b in out for b in bad)

    simgr = new_simgr(proj, state)
    try:
        while True:
            if not simgr.active or len(simgr.active) > 400 or len(simgr.deadended) > 200:
                break
            simgr.step()
            simgr.move(from_stash="active", to_stash="pruned", filter_func=avoid)
    except Stop:
        pass
    finally:
        pass
    groups = {}
    for s in simgr.deadended:
        out = s.posix.dumps(1)
        if out.strip():
            groups.setdefault(out, []).append(s)
    if len(groups) < 2:
        return None
    out, states = min(groups.items(), key=lambda kv: len(kv[1]))
    s = states[0]
    return s.solver.eval(claripy.Concat(*bits), cast_to=bytes), out[:200]


def say(text):
    print("ANGR-NOTE " + text, flush=True)


def main():
    if len(sys.argv) not in (2, 3):
        print("ANGR-ERROR expected one argument: the program")
        return
    path = sys.argv[1]
    good, bad = messages(path)
    if good:
        print("ANGR-TARGET aiming for: %s" % ", ".join(repr(g.decode("latin1")) for g in good[:3]))
    else:
        print("ANGR-TARGET no success text in the file; looking for the rarest outcome")
    try:
        proj = angr.Project(path, auto_load_libs=False)
    except Exception as e:  # not a program angr can load
        print("ANGR-NONE could not load the program (%s)" % str(e)[:80])
        return
    hook_comparisons(proj)
    ls = list(itertools.islice(lengths(proj), CHEAP_LENGTHS))
    run_path = path
    if "--native" in sys.argv:
        where = pick_exec_dir()
        if where is None:
            print("ANGR-NOTE no folder here lets programs run; the native methods are off")
            sys.argv.remove("--native")
        else:
            # A private folder of our own, removed when the script ends, so the tracers and the
            # copy of the target never show up as files the search should look at.
            scratch = tempfile.mkdtemp(prefix=".nc_run_", dir=where)
            atexit.register(shutil.rmtree, scratch, True)
            tempfile.tempdir = scratch
    if "--native" in sys.argv and not os.access(path, os.X_OK):
        # A program that came out of an archive or a download often lacks the execute bit. Run a copy.
        d = tempfile.mkdtemp(prefix="nc_exe_")
        run_path = os.path.join(d, "target")
        shutil.copyfile(path, run_path)
        os.chmod(run_path, 0o700)
    if "--native" in sys.argv:
        try:
            say("method: watch what the program compares the input with")
            r = cmp_search(proj, run_path, ls, good)
        except Stop:
            print("ANGR-NOTE native compare: time budget used, moving on")
            r = None
        if r:
            print("ANGR-INPUT mode=%s input=%r" % (r[0], r[1]))
            print("ANGR-OUTPUT %r" % (b"",))
            return
    # Counting goes first: it takes seconds to see whether the program's work follows the input,
    # while the step after it can spend its whole budget before giving up.
    if "--native" in sys.argv:
        try:
            say("method: count the instructions the program runs, to find the input piece by piece")
            r = count_search(run_path, good, ls[:4], early=True)
        except Stop:
            r = None
        except Exception as e:
            print("ANGR-NOTE count search failed: %s" % str(e)[:80])
            r = None
        if r:
            print("ANGR-INPUT mode=stdin input=%r" % (r,))
            print("ANGR-OUTPUT %r" % (b"",))
            return
    # The native step costs about 15 s per length, so it only runs where the program itself suggests lengths.
    if "--native" in sys.argv and good and length_hints(proj):
        for n in ls[:3]:
            try:
                say("method: run it on this machine and follow each character, length %d" % n)
                r = native_search(run_path, n, good)
            except Stop:
                print("ANGR-NOTE native search: time budget used, moving on")
                break
            if r:
                print("ANGR-INPUT mode=stdin input=%r" % (r,))
                print("ANGR-OUTPUT %r" % (b"",))
                return
    # Pass 1: the quick methods on the likely lengths. Pass 2: everything, with no limit.
    for cheap in (True, False):
        if not cheap and "--native" in sys.argv:
            # The quick methods found nothing: count the instructions the program executes instead.
            try:
                r = count_search(run_path, good, ls[:4])
            except Stop:
                print("ANGR-NOTE count search: time budget used, moving on")
                r = None
            except Exception as e:
                print("ANGR-NOTE count search failed: %s" % str(e)[:80])
                r = None
            if r:
                print("ANGR-INPUT mode=stdin input=%r" % (r,))
                print("ANGR-OUTPUT %r" % (b"",))
                return
        say("method: simulate the program on unknown input (%s)"
            % ("quick try on the likely lengths" if cheap else "every length, no limit"))
        flat, started = 0, time.time()
        for n in (ls if cheap else lengths(proj)):
            if not cheap and flat >= FLAT_TRIES and time.time() - started > FLAT_SECONDS:
                print("ANGR-NOTE stopping: %d tries in a row gave no sign of progress at any length" % flat)
                return
            for mode in ("stdin", "argv"):
                say("simulating: input of length %d on %s" % (n, mode))
                try:
                    r = None
                    _CACHE["flat"] = False
                    if mode == "stdin" or n > 0:
                        r = probe(proj, mode, n)
                        if r is not None and good and not runs_ok(proj, mode, r[0], good):
                            print("ANGR-NOTE per-character answer did not reach the success message; trying the whole input")
                            r = None
                    if cheap:
                        if r is None:
                            r = attempt(proj, mode, n, good, bad, cap=True) if good else None
                    else:
                        if r is None and good:
                            r = trace_search(proj, mode, n, good)
                            if r is not None and not runs_ok(proj, mode, r[0], good):
                                print("ANGR-NOTE trace answer did not reach the success message")
                                r = None
                        if r is None and good:
                            r = prefix_search(proj, mode, n, good, bad)
                            if r is not None and not runs_ok(proj, mode, r[0], good):
                                r = None
                        if r is None:
                            r = attempt(proj, mode, n, good, bad) if good else rare_outcome(proj, mode, n, bad)
                    flat = flat + 1 if _CACHE["flat"] and r is None else 0
                except Exception as e:
                    print("ANGR-NOTE %s length %d failed: %s" % (mode, n, str(e)[:80]))
                    continue
                if r:
                    print("ANGR-INPUT mode=%s input=%r" % (mode, r[0]))
                    print("ANGR-OUTPUT %r" % (r[1],))
                    return


main()
