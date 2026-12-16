#!/usr/bin/env python3
"""Find the input a check function accepts, with real analysers instead of our own interpreter.

Usage: python3 -I checkfn.py <abs target .c/.cpp/.java file>

C and C++: the file is compiled (never started) and angr executes only the check function, with the
string it receives unknown. Java: a small harness asserts that the check never succeeds, and the
counterexample JBMC finds is the input. Both report only when exactly one input is accepted.
"""
import importlib.util, json, os, re, shutil, signal, subprocess, sys, tempfile

MAX_LENGTH = 48
MAX_STATES = 2000
JBMC = os.environ.get("CTFA_JBMC", "/opt/jbmc")

spec = importlib.util.spec_from_file_location("invert", os.path.join(os.path.dirname(os.path.abspath(__file__)), "invert.py"))
invert = importlib.util.module_from_spec(spec)
spec.loader.exec_module(invert)


def quiet(cmd, cwd, timeout, memory=None):
    def cap():
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))

    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout,
                          preexec_fn=cap if memory else None)


# ---- C: compile, then execute the one function symbolically ---------------------------------
C_CHECK = re.compile(r"\b(?:int|bool|_Bool|char)\s+(\w+)\s*\(\s*(?:const\s+)?(?:(?:un)?signed\s+)?char\s*(?:\*\s*\w+|\w+\s*\[\s*\d*\s*\])"
                     r"\s*(?:,\s*(?:int|size_t|unsigned(?:\s+int)?)\s+\w+\s*)?\)\s*\{")


def c_check(path, text, work, desc):
    names = [n for n in C_CHECK.findall(text) if n != "main"]
    if not names:
        return
    compiler = "g++" if path.endswith(".cpp") else "gcc"
    so = os.path.join(work, "check.so")
    built = quiet([compiler, "-O0", "-w", "-shared", "-fPIC", "-o", so, path], work, 120)
    if built.returncode:
        print(f"GATE-NOTE: could not compile the source: {built.stderr.strip().splitlines()[:1]}")
        return
    import logging

    import angr

    logging.disable(logging.CRITICAL)
    try:
        import claripy
    except ImportError:
        from angr import claripy
    proj = angr.Project(so, auto_load_libs=False)
    names.sort(key=lambda n: not re.search(r"(?i)check|valid|verify|test|pass|flag|auth", n))
    for name in names[:4]:
        symbol = proj.loader.main_object.get_symbol(name)
        if symbol is None:
            continue
        for length in invert.lengths(text) if len(invert.lengths(text)) < 8 else range(1, MAX_LENGTH + 1):
            chars = [claripy.BVS(f"c{i}", 8) for i in range(length)]
            buf = claripy.Concat(*chars, claripy.BVV(0, 8))
            options = {angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY, angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS}
            state = proj.factory.call_state(symbol.rebased_addr, angr.PointerWrapper(buf, buffer=True), length,
                                            prototype="int f(char *s, int n)", add_options=options)
            for c in chars:
                state.solver.add(c >= 32, c <= 126)
            sim = proj.factory.simulation_manager(state)
            steps = 0
            while sim.active and steps < 20000 and len(sim.active) < MAX_STATES:
                sim.step()
                steps += 1
            if sim.active:
                print(f"GATE-NOTE: {name}: too many paths at length {length}")
                break
            found = set()
            for end in sim.deadended:
                value = end.regs.eax
                ok = [value != 0]
                if end.solver.satisfiable(extra_constraints=ok):
                    whole = claripy.Concat(*chars) if length > 1 else chars[0]
                    for n in end.solver.eval_upto(whole, 2, extra_constraints=ok, cast_to=bytes):
                        found.add(n.decode("latin1"))
                if len(found) > 1:
                    break
            if len(found) == 1:
                invert.report(found.pop(), desc, name)
                return
            if found:
                print(f"GATE-NOTE: {name} accepts several inputs of length {length}, for example {sorted(found)[0]}")
                return


# ---- Java: a harness for JBMC ----------------------------------------------------------------
J_CHECK = re.compile(r"\b(static\s+)?boolean\s+(\w+)\s*\(\s*(?:final\s+)?(String|char\s*\[\s*\])\s+\w+\s*\)")


def harness(cls, static, method, kind, length, excluded):
    names = [f"c{i}" for i in range(length)]
    lines = [f"    char {n} = CProver.nondetChar();\n    CProver.assume({n} >= 32 && {n} <= 126);" for n in names]
    for values in excluded:
        lines.append("    CProver.assume(!(" + " && ".join(f"{n} == {ord(v)}" for n, v in zip(names, values)) + "));")
    array = "new char[] {" + ", ".join(names) + "}"
    argument = f"new String({array})" if kind == "String" else array
    call = f"{cls}.{method}" if static else f"new {cls}().{method}"
    return ("import org.cprover.CProver;\npublic class CtfaHarness {\n  public static void main(String[] args) {\n"
            + "\n".join(lines) + f"\n    boolean ok = {call}({argument});\n    assert !ok;\n  }}\n}}\n")


def counterexample(output, length):
    """The values of c0.. in the failed trace, or None when the assertion holds."""
    values = {}
    for block in json.loads(output):
        for result in block.get("result", []):
            if result.get("status") != "FAILURE" or "CtfaHarness" not in result.get("property", ""):
                continue
            for step in result.get("trace", []):
                if step.get("stepType") == "assignment" and re.fullmatch(r"c\d+", step.get("lhs", "")):
                    data = step.get("value", {}).get("data", "")
                    if data:
                        values[step["lhs"]] = data
    if len(values) < length:
        return None
    out = ""
    for i in range(length):
        data = values[f"c{i}"]
        m = re.fullmatch(r"'(.)'", data, re.S)
        out += m.group(1) if m else chr(int(re.sub(r"\D", "", data) or 0))
    return out


def java_check(path, text, work, desc):
    found = J_CHECK.findall(text)
    cls = re.search(r"\bclass\s+(\w+)", text)
    jar = os.path.join(JBMC, "cprover-api.jar")
    models = os.path.join(JBMC, "core-models.jar")
    if not found or not cls or not os.path.exists(jar) or not shutil.which("javac"):
        return
    if re.search(r"^\s*package\s", text, re.M):
        text = re.sub(r"^\s*package\s+[\w.]+\s*;", "", text, flags=re.M)
    cls = (re.search(r"\bpublic\s+(?:final\s+)?class\s+(\w+)", text) or cls).group(1)
    with open(os.path.join(work, cls + ".java"), "w") as f:
        f.write(text)
    found.sort(key=lambda m: not re.search(r"(?i)check|valid|verify|test|pass|flag|auth", m[1]))
    hints = invert.lengths(text)
    for static, method, kind in found[:4]:
        kind = "String" if kind == "String" else "char[]"
        for length in hints if len(hints) < 8 else range(1, MAX_LENGTH + 1):
            answers = []
            for _ in range(2):
                with open(os.path.join(work, "CtfaHarness.java"), "w") as f:
                    f.write(harness(cls, bool(static), method, kind, length, answers))
                built = quiet(["javac", "--release", "11", "-nowarn", "-proc:none", "-g", "-cp", jar + ":.", "-d", ".", "CtfaHarness.java", cls + ".java"], work, 120)
                if built.returncode:
                    print(f"GATE-NOTE: could not compile the harness: {built.stderr.strip().splitlines()[:1]}")
                    return
                run = quiet([os.path.join(JBMC, "jbmc"), "CtfaHarness", "--classpath", f".:{models}:{jar}", "--unwind",
                             str(length + 3), "--trace", "--json-ui"], work, 300, memory=3 << 30)
                if run.returncode not in (0, 10):
                    print(f"GATE-NOTE: JBMC gave up on {method} at length {length} (memory or unsupported code)")
                    return
                try:
                    value = counterexample(run.stdout, length)
                except ValueError:
                    print("GATE-NOTE: JBMC did not return a readable result")
                    return
                if value is None:
                    break
                answers.append(value)
            if len(answers) == 1:
                invert.report(answers[0], desc, method)
                return
            if answers:
                print(f"GATE-NOTE: {method} accepts several inputs of length {length}, for example {answers[0]}")
                return


def main():
    path = sys.argv[1]
    low = path.lower()
    if not low.endswith((".c", ".cpp", ".java")):
        return
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, lambda *_: sys.exit(print("GATE-NOTE: check analysis stopped after 900 s")))
        signal.alarm(900)
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read(400_000)
    desc_path = os.path.join(os.path.dirname(path), "description.txt")
    desc = open(desc_path, errors="replace").read(20_000) if os.path.exists(desc_path) else ""
    if os.path.exists("ctfa-facts.txt"):
        desc += "\n" + open("ctfa-facts.txt", errors="replace").read(100_000)
    with tempfile.TemporaryDirectory() as work:
        try:
            (java_check if low.endswith(".java") else c_check)(path, text, work, desc)
        except subprocess.TimeoutExpired:
            print("GATE-NOTE: the analyser did not finish in time")
        except Exception as e:  # an analyser failing must not stop the other steps
            print(f"GATE-NOTE: check analysis failed: {type(e).__name__}: {str(e)[:150]}")


if __name__ == "__main__":
    main()
