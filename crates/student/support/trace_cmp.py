# gdb script (run inside gdb only): show what a program compares its input against.
# It stops at the string and memory comparison functions, prints both sides, and goes on.
import os
import gdb

FUNCS = ["strcmp", "strncmp", "memcmp", "bcmp", "strcasecmp", "strncasecmp", "strstr"]
HERE = os.path.dirname(os.path.abspath(__file__))


def args():
    try:
        return [int(gdb.parse_and_eval(r)) & 0xFFFFFFFFFFFFFFFF for r in ("$rdi", "$rsi", "$rdx")]
    except gdb.error:
        sp = int(gdb.parse_and_eval("$esp")) & 0xFFFFFFFF
        inf = gdb.selected_inferior()
        return [int.from_bytes(bytes(inf.read_memory(sp + o, 4)), "little") for o in (4, 8, 12)]


def text(addr, n=80):
    inf = gdb.selected_inferior()
    for size in (n, 32, 8, 1):
        try:
            raw = bytes(inf.read_memory(addr, size))
            return raw.split(b"\0")[0].decode("latin1")
        except gdb.error:
            continue
    return "?"


class Cmp(gdb.Breakpoint):
    def __init__(self, name):
        super().__init__(name)
        self.fname = name

    def stop(self):
        try:
            a, b, n = args()
            extra = ""
            if self.fname in ("memcmp", "bcmp", "strncmp", "strncasecmp") and n < 4096:
                extra = " n=%d" % n
            print("CMP %s %r %r%s" % (self.fname, text(a), text(b), extra))
        except gdb.error as e:
            print("CMP %s unreadable (%s)" % (self.fname, e))
        return False


gdb.execute("set pagination off")
gdb.execute("set breakpoint pending on")
gdb.execute("set confirm off")
for f in FUNCS:
    Cmp(f)
try:
    gdb.execute("run AAAAAAAAAAAAAAAA < " + os.path.join(HERE, "trace_input.txt"))
except gdb.error as e:
    print("TRACE-ERROR", e)
print("TRACE-END")
