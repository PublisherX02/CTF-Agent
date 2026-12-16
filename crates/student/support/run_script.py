#!/usr/bin/env python3
"""Start a challenge's own script and report what it prints. Needs --native (the --run opt-in).

Usage: python3 -I run_script.py <abs target> --native

The challenge folder is copied to a temporary folder and the script runs there, with a time limit.
For Python: input() is answered only with values the challenge itself gives away (a password file,
a string the script compares the input with directly). Hashes are never guessed against. Code the
script passes to exec() is printed, which undoes the usual "packed script" layer. For AArch64
assembly the file is compiled and run under qemu with the arguments from the challenge text.
"""
import ast, builtins, os, re, shutil, subprocess, sys, tempfile

LIMIT = 30


def harness(script):
    """Runs inside the child process."""
    src = open(script, encoding="utf-8", errors="replace").read()
    given = []
    for f in sorted(os.listdir(".")):
        if re.search(r"(?i)^(pw|pass(word)?)\b.*\.txt$", f):
            given.append(open(f, errors="replace").read().strip())
    real_exec = builtins.exec

    def shown_exec(code, *a):
        if isinstance(code, (str, bytes)):
            text = code.decode("utf-8", "replace") if isinstance(code, bytes) else code
            print("RUN-EXEC: " + text[:4000])
        if not a:
            f = sys._getframe(1)
            a = (f.f_globals, f.f_locals)
        return real_exec(code, *a)

    def answer_input(prompt=""):
        print(prompt, end="")
        frame = sys._getframe(1)
        tried = list(given)
        for node in ast.walk(TREE):
            if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
                for side in (node.left, node.comparators[0]):
                    expr = ast.Expression(body=side)
                    calls = [n for n in ast.walk(side) if isinstance(n, ast.Call)]
                    if all(isinstance(c.func, ast.Name) and c.func.id in ("chr", "str", "ord") for c in calls):
                        try:
                            v = eval(compile(expr, "<cmp>", "eval"), frame.f_globals, {})
                        except Exception:
                            continue
                        if isinstance(v, str) and v:
                            tried.append(v)
        value = tried[0] if tried else ""
        print(value)
        return value

    TREE = ast.parse(src)
    builtins.exec = shown_exec
    builtins.input = answer_input
    g = {"__name__": "__main__", "__file__": script}
    try:
        real_exec(compile(src, script, "exec"), g)
    finally:
        # A function that prints the flag but is never called.
        for n, v in list(g.items()):
            if callable(v) and "flag" in n.lower() and getattr(v, "__code__", None) and v.__code__.co_argcount == 0:
                try:
                    r = v()
                    if r is not None:
                        print(r)
                except Exception:
                    pass


def repair(path, error):
    """Undo the two beginner errors: a stray indent, and = where == is meant."""
    lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
    m = re.search(r'line (\d+)', error)
    if not m:
        return False
    i = int(m.group(1)) - 1
    if not 0 <= i < len(lines):
        return False
    if "IndentationError" in error:
        lines[i] = lines[i].lstrip()
    elif re.match(r"\s*(if|elif|while)\b", lines[i]):
        lines[i] = re.sub(r"(?<![=!<>])=(?!=)", "==", lines[i])
    else:
        return False
    open(path, "w", encoding="utf-8").write("\n".join(lines))
    print(f"RUN-NOTE: repaired line {i + 1} of the script")
    return True


def run(cmd, cwd):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=LIMIT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        print("RUN-NOTE: stopped after the time limit")
        return ""
    print(p.stdout.decode("utf-8", "replace")[:100_000])
    return p.stderr.decode("utf-8", "replace")[-2000:]


def arm(path, work, desc):
    call = re.search(r"(?i)arguments?\s+(\d+)(?:\s+and\s+(\d+))?", desc)
    args = [a for a in call.groups() if a] if call else []
    exe = os.path.join(work, "a.out")
    err = run(["aarch64-linux-gnu-gcc", "-static", "-o", exe, path], work)
    if not os.path.exists(exe):
        print("RUN-NOTE: could not build the assembly: " + err[-300:])
        return
    p = subprocess.run(["qemu-aarch64", exe] + args, cwd=work, capture_output=True, timeout=LIMIT)
    out = p.stdout.decode("utf-8", "replace")
    print(out[:4000])
    nums = re.findall(r"-?\d+", out)
    if nums and "picoCTF" in desc:
        n = int(nums[-1]) & 0xFFFFFFFF
        value = f"{n:08x}" if "no 0x" in desc.lower() else str(n)
        print("RUN-FLAG: picoCTF{%s}" % value)


def main():
    if "--native" not in sys.argv:
        print("RUN-NOTE: starting the script needs --run")
        return
    target = sys.argv[1]
    folder = os.path.dirname(target)
    name = os.path.basename(target)
    desc = ""
    if os.path.exists(os.path.join(folder, "description.txt")):
        desc = open(os.path.join(folder, "description.txt"), errors="replace").read()
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "c")
        shutil.copytree(folder, work, symlinks=True)
        script = os.path.join(work, name)
        if name.endswith(".S"):
            return arm(script, work, desc)
        if name.endswith(".sh"):
            run(["bash", script], work)
            return
        me = os.path.abspath(__file__)
        datas = [f for f in os.listdir(work) if re.search(r"\.(en|enc)$", f)]
        argsets = [[]]
        if datas and "'-d'" in open(script, errors="replace").read().replace('"', "'"):
            argsets = [["-d", datas[0]]]
        for extra in argsets:
            for _ in range(4):
                err = run([sys.executable, "-I", me, "--child", script] + extra, work)
                if not (("SyntaxError" in err or "IndentationError" in err) and repair(script, err)):
                    break


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--child":
        script = sys.argv[2]
        sys.argv = sys.argv[2:]
        harness(script)
    else:
        main()
