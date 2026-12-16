# gdb script (run inside gdb only): run the program, stop just before it exits, and list the
# text strings that are in its memory but NOT in the program file. Those were built while it ran:
# a decoded message, a computed password, sometimes the flag itself.
import os
import re
import gdb

HERE = os.path.dirname(os.path.abspath(__file__))
MIN_LEN = 6
MAX_CANDIDATES = 1500
MAX_LINES = 40

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("set startup-with-shell off")
prog = os.path.realpath(gdb.objfiles()[0].filename)
with open(prog, "rb") as f:
    file_bytes = f.read(32 << 20)
gdb.execute("catch syscall exit_group")
gdb.execute("catch syscall exit")
try:
    gdb.execute("run AAAAAAAAAAAAAAAA < %s > /dev/null 2>&1" % os.path.join(HERE, "trace_input.txt"))
except gdb.error as e:
    print("RUN-ERROR %s" % str(e)[:120])

inf = gdb.selected_inferior()
if not inf.pid:
    print("DUMP-END the program was not running at the end (it may have been killed)")
else:
    env_blob = "\n".join("%s=%s" % kv for kv in os.environ.items()).encode("latin1", "replace")
    found = {}
    try:
        maps = gdb.execute("info proc mappings", to_string=True)
    except gdb.error:
        maps = ""
    for line in maps.splitlines():
        t = line.split()
        if len(t) < 5 or not t[0].startswith("0x"):
            continue
        perms = t[4] if re.match(r"^[r-][w-][x-][ps-]$", t[4]) else ""
        name = t[5] if len(t) > 5 else (t[4] if not perms else "")
        if "w" not in perms:
            continue
        # the program's own memory, the heap and the stack; not the system libraries
        if not (name == "" or name.startswith("[") or os.path.realpath(name) == prog):
            continue
        start, end = int(t[0], 16), int(t[1], 16)
        if end - start > 64 << 20:
            continue
        try:
            data = bytes(inf.read_memory(start, end - start))
        except gdb.error:
            continue
        label = name or "memory"
        for m in re.finditer(rb"[\x20-\x7e]{%d,200}" % MIN_LEN, data):
            s = m.group(0)
            if s in env_blob or b"AAAAAAAA" in s or s in found:
                continue
            found[s] = label
            if len(found) >= MAX_CANDIDATES:
                break
    fresh = [(s, l) for s, l in found.items() if s not in file_bytes]
    flaglike = re.compile(rb"[A-Za-z0-9_]{2,16}\{[^{}]{4,120}\}")
    fresh.sort(key=lambda sl: (0 if flaglike.search(sl[0]) else 1, -len(sl[0])))
    for s, l in fresh[:MAX_LINES]:
        print("RUNTIME-STRING [%s] %s" % (l, s.decode("latin1")))
    print("DUMP-END %d runtime-built strings (shown up to %d)" % (len(fresh), MAX_LINES))
