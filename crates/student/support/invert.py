#!/usr/bin/env python3
"""Invert a password check written in source: run it with the password unknown and ask z3.

Usage: python3 -I invert.py <abs target source file>

Reads one Java, C, C++, JavaScript or Python file. Nothing from the file is executed: it is parsed
and interpreted here, so loops, permutations and table lookups need no special rules. Anything the
interpreter does not understand stops it, and nothing is reported.
"""
import ast, os, re, signal, sys

import z3

MAX_STEPS = 200_000


class Unsupported(Exception):
    pass


# ---- values --------------------------------------------------------------------------------
def sym(v):
    return isinstance(v, z3.ExprRef)


def bv(v):
    if isinstance(v, z3.BoolRef):
        return z3.If(v, z3.BitVecVal(1, 32), z3.BitVecVal(0, 32))
    if sym(v):
        return v
    if isinstance(v, str) and len(v) == 1:
        v = ord(v)
    if isinstance(v, (bool, int)):
        return z3.BitVecVal(int(v), 32)
    raise Unsupported("not a number")


def truth(v):
    if isinstance(v, z3.BoolRef):
        return v
    if sym(v):
        return v != 0
    return bool(v)


def both(a, b):
    if a is True:
        return b
    if b is True:
        return a
    if a is False or b is False:
        return False
    return z3.And(a, b)


def either(a, b):
    if a is False:
        return b
    if b is False:
        return a
    if a is True or b is True:
        return True
    return z3.Or(a, b)


def negate(a):
    return not a if isinstance(a, bool) else z3.Not(a)


def wrap(kind, v):
    """Keep a value inside the range of its declared type."""
    bits = {"byte": (8, True), "char": (16, False), "short": (16, True), "uint8_t": (8, False),
            "unsigned char": (8, False), "uint32_t": (32, False), "unsigned": (32, False)}.get(kind)
    if not bits or isinstance(v, (list, str)):
        return v
    n, signed = bits
    if n == 32:
        return v
    if sym(v):
        low = z3.Extract(n - 1, 0, bv(v))
        return z3.SignExt(32 - n, low) if signed else z3.ZeroExt(32 - n, low)
    v &= (1 << n) - 1
    return v - (1 << n) if signed and v >> (n - 1) else v


def as_list(v):
    if isinstance(v, str):
        return [ord(c) for c in v]
    if isinstance(v, list):
        return v
    raise Unsupported("not a sequence")


def same(a, b):
    a, b = as_list(a), as_list(b)
    if len(a) != len(b):
        return False
    out = True
    for x, y in zip(a, b):
        out = both(out, bv(x) == bv(y) if sym(x) or sym(y) else x == y)
    return out


def arith(op, a, b):
    if op == "==" or op == "!=":
        if isinstance(a, (list, str)) and isinstance(b, (list, str)):
            r = same(a, b)
        elif isinstance(a, (list, str)) and len(a) == 1:
            r = arith("==", a[0], b)
        elif isinstance(b, (list, str)) and len(b) == 1:
            r = arith("==", a, b[0])
        else:
            r = bv(a) == bv(b) if sym(a) or sym(b) else a == b
        return r if op == "==" else negate(r)
    if op == "+" and isinstance(a, (str, list)) and isinstance(b, (str, list)):
        return as_list(a) + as_list(b)
    if isinstance(a, str):
        a = as_list(a)[0]
    if isinstance(b, str):
        b = as_list(b)[0]
    if sym(a) or sym(b):
        x, y = bv(a), bv(b)
    else:
        x, y = int(a), int(b)
    if op == ">>>":
        return z3.LShR(x, y) if sym(x) else (x & 0xFFFFFFFF) >> y
    if op == "/":
        if sym(x):
            return x / y
        return int(x / y)
    if op == "%":
        if sym(x):
            return z3.SRem(x, y)
        return x - int(x / y) * y
    table = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "&": lambda: x & y, "|": lambda: x | y,
             "^": lambda: x ^ y, "<<": lambda: x << y, ">>": lambda: x >> y, "<": lambda: x < y, ">": lambda: x > y,
             "<=": lambda: x <= y, ">=": lambda: x >= y}
    if op not in table:
        raise Unsupported("operator " + op)
    r = table[op]()
    if not sym(r) and not isinstance(r, bool):
        r = ((r + 0x80000000) & 0xFFFFFFFF) - 0x80000000
    return r


# ---- interpreter ----------------------------------------------------------------------------
class Break(Exception):
    pass


class Continue(Exception):
    pass


class Machine:
    def __init__(self, functions, constants):
        self.functions = functions
        self.steps = 0
        self.depth = 0
        self.constraints = []
        self.globals = {}
        for name, expr in constants:
            try:
                self.globals[name] = self.value(expr, self.globals)
            except Unsupported:
                pass

    def call(self, name, args):
        params, body = self.functions[name]
        if len(params) != len(args) or self.depth > 20:
            raise Unsupported("call " + name)
        env = dict(self.globals)
        env.update(zip(params, args))
        frame = {"live": True, "returns": []}
        self.depth += 1
        self.run(body, env, True, frame)
        self.depth -= 1
        out = None
        for guard, v in frame["returns"]:
            if guard is True:
                return v if out is None else out if not sym(out) else z3.If(truth(out), bv(out), bv(v))
            v_truth = both(guard, truth(v))
            out = v_truth if out is None else either(out, v_truth)
        return out

    def run(self, stmt, env, guard, frame):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise Unsupported("too long")
        if guard is False or frame["live"] is False:
            return
        kind = stmt[0]
        if kind == "block":
            for s in stmt[1]:
                self.run(s, env, guard, frame)
        elif kind == "decl":
            _, type_, name, init = stmt
            env[name] = wrap(type_, self.value(init, env)) if init is not None else 0
            if isinstance(env[name], list):
                env[name] = [wrap(type_, x) for x in env[name]]
        elif kind == "assign":
            _, target, op, expr = stmt
            v = self.value(expr, env)
            if op:
                v = arith(op, self.value(target, env), v)
            self.store(target, v, env, guard)
        elif kind == "expr":
            self.value(stmt[1], env)
        elif kind == "return":
            here = both(guard, frame["live"])
            frame["returns"].append((here, self.value(stmt[1], env) if stmt[1] is not None else 0))
            frame["live"] = False if guard is True else both(frame["live"], negate(guard))
        elif kind == "if":
            c = truth(self.value(stmt[1], env))
            if isinstance(c, bool):
                chosen = stmt[2] if c else stmt[3]
                if chosen:
                    self.run(chosen, env, guard, frame)
            else:
                self.run(stmt[2], env, both(guard, c), frame)
                if stmt[3]:
                    self.run(stmt[3], env, both(guard, negate(c)), frame)
        elif kind in ("for", "while"):
            _, init, cond, step, body = stmt
            if init:
                self.run(init, env, guard, frame)
            while True:
                c = truth(self.value(cond, env)) if cond is not None else True
                if not isinstance(c, bool):
                    raise Unsupported("loop bound depends on the input")
                if not c or frame["live"] is False:
                    break
                try:
                    self.run(body, env, guard, frame)
                except Break:
                    break
                except Continue:
                    pass
                if step:
                    self.run(step, env, guard, frame)
                self.steps += 1
                if self.steps > MAX_STEPS:
                    raise Unsupported("too long")
        elif kind == "break":
            if guard is not True:
                raise Unsupported("break depends on the input")
            raise Break
        elif kind == "continue":
            if guard is not True:
                raise Unsupported("continue depends on the input")
            raise Continue
        else:
            raise Unsupported(kind)

    def store(self, target, v, env, guard):
        def merge(old):
            if guard is True:
                return v
            if isinstance(v, (list, str)) or isinstance(old, (list, str)):
                raise Unsupported("array chosen by the input")
            return z3.If(guard, bv(v), bv(old))

        if target[0] == "var":
            env[target[1]] = merge(env.get(target[1], 0))
        elif target[0] == "index":
            array = self.value(target[1], env)
            i = self.value(target[2], env)
            if not isinstance(array, list) or sym(i) or not 0 <= i < 4096:
                raise Unsupported("write at an unknown place")
            array.extend([0] * (i + 1 - len(array)))
            array[i] = merge(array[i])
        else:
            raise Unsupported("assignment")

    def value(self, e, env):
        self.steps += 1
        if self.steps > MAX_STEPS * 4:
            raise Unsupported("too long")
        kind = e[0]
        if kind == "num":
            return e[1]
        if kind == "str":
            return e[1]
        if kind == "var":
            if e[1] in env:
                return env[e[1]]
            raise Unsupported("unknown name " + e[1])
        if kind == "arr":
            return [self.value(x, env) for x in e[1]]
        if kind == "new":
            n = self.value(e[1], env)
            if sym(n) or not 0 <= n < 4096:
                raise Unsupported("array size")
            return [0] * n
        if kind == "index":
            a, i = self.value(e[1], env), self.value(e[2], env)
            a = as_list(a)
            if not sym(i):
                if i == len(a):
                    return 0
                if not -len(a) <= i < len(a):
                    raise Unsupported("index out of range")
                return a[i]
            if not 0 < len(a) <= 1024:
                raise Unsupported("table too large")
            self.constraints.append(z3.ULT(bv(i), len(a)))
            out = bv(a[-1])
            for k in range(len(a) - 2, -1, -1):
                out = z3.If(bv(i) == k, bv(a[k]), out)
            return out
        if kind == "slice":
            a = self.value(e[1], env)
            lo, hi, step = (self.value(x, env) if x is not None else None for x in e[2:5])
            return as_list(a)[slice(lo, hi, step)]
        if kind == "bin":
            op = e[1]
            if op in ("&&", "||"):
                a = truth(self.value(e[2], env))
                if (op == "&&" and a is False) or (op == "||" and a is True):
                    return a
                b = truth(self.value(e[3], env))
                return both(a, b) if op == "&&" else either(a, b)
            return arith(op, self.value(e[2], env), self.value(e[3], env))
        if kind == "un":
            v = self.value(e[2], env)
            if e[1] == "!":
                return negate(truth(v))
            if isinstance(v, str):
                v = ord(v)
            return -v if e[1] == "-" else ~v
        if kind == "cond":
            c = truth(self.value(e[1], env))
            if isinstance(c, bool):
                return self.value(e[2] if c else e[3], env)
            return z3.If(c, bv(self.value(e[2], env)), bv(self.value(e[3], env)))
        if kind == "cast":
            return wrap(e[1], self.value(e[2], env))
        if kind == "len":
            return len(self.value(e[1], env))
        if kind == "method":
            return self.method(e[1], self.value(e[2], env) if e[2] is not None else None, [self.value(x, env) for x in e[3]])
        if kind == "comp":
            _, element, names, source = e
            out = []
            for item in self.value(source, env):
                inner = dict(env)
                inner.update(zip(names, item if len(names) > 1 else [item]))
                out.append(self.value(element, inner))
            return out
        raise Unsupported(kind)

    def method(self, name, obj, args):
        if obj is None and name in self.functions:
            return self.call(name, args)
        first = obj if obj is not None else args[0] if args else None
        rest = args if obj is not None else args[1:]
        if name in ("charAt", "charCodeAt"):
            return as_list(obj)[rest[0]]
        if name in ("toCharArray", "getBytes", "StringBuilder", "StringBuffer", "toString", "valueOf", "String", "list", "str", "join", "join_", "encode", "decode", "bytes", "bytearray"):
            return list(as_list(first))
        if name in ("length", "strlen", "len"):
            return len(first)
        if name in ("equals", "Arrays.equals"):
            return same(first, rest[0])
        if name in ("strcmp", "strncmp", "memcmp"):
            a, b = as_list(args[0]), as_list(args[1])
            if len(args) > 2:
                a, b = a[:args[2]], b[:args[2]]
            return z3.If(z3.And(same(a, b)) if sym(same(a, b)) else z3.BoolVal(same(a, b)), z3.BitVecVal(0, 32), z3.BitVecVal(1, 32))
        if name in ("substring", "slice"):
            return as_list(obj)[rest[0]:rest[1] if len(rest) > 1 else None]
        if name == "ord":
            return as_list(first)[0] if isinstance(first, (str, list)) else first
        if name == "chr":
            return [first]
        if name == "range":
            return list(range(*args))
        if name == "enumerate":
            return [[i, v] for i, v in enumerate(as_list(first))]
        if name == "zip":
            return [list(t) for t in zip(*(as_list(a) for a in args))]
        if name in ("reversed", "reverse"):
            return list(reversed(as_list(first)))
        if name == "all":
            out = True
            for x in as_list(first):
                out = both(out, truth(x))
            return out
        if name == "min" or name == "max":
            values = as_list(first) if len(args) == 1 else args
            return min(values) if name == "min" else max(values)
        raise Unsupported("call " + name)


# ---- C-like parser --------------------------------------------------------------------------
TOKEN = re.compile(r"""\s+|//[^\n]*|/\*.*?\*/|\#[^\n]*|
    (?P<num>0[xX][0-9a-fA-F]+[uUlL]*|0[bB][01]+|\d+[uUlL]*)|(?P<str>"(?:\\.|[^"\\])*")|(?P<chr>'(?:\\.|[^'\\])+')|
    (?P<name>[A-Za-z_$][\w$]*)|(?P<op>>>>=|<<=|>>=|>>>|===|!==|\+\+|--|&&|\|\||==|!=|<=|>=|<<|>>|->|\+=|-=|\*=|/=|%=|&=|\|=|\^=|\S)""",
                   re.S | re.X)
TYPES = {"int", "char", "byte", "short", "long", "boolean", "bool", "String", "void", "float", "double", "unsigned",
         "signed", "const", "static", "final", "var", "let", "uint8_t", "uint32_t", "size_t", "public", "private",
         "protected", "function"}
BINARY = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!=", "===", "!=="], ["<", ">", "<=", ">="], ["<<", ">>", ">>>"],
          ["+", "-"], ["*", "/", "%"]]


def unquote(s):
    return bytes(s[1:-1], "latin-1", "replace").decode("unicode_escape")


class C:
    def __init__(self, text):
        self.t = [(m.lastgroup, m.group()) for m in TOKEN.finditer(text) if m.lastgroup]
        self.i = 0

    def peek(self, k=0):
        return self.t[self.i + k][1] if self.i + k < len(self.t) else ""

    def kind(self, k=0):
        return self.t[self.i + k][0] if self.i + k < len(self.t) else ""

    def take(self, want=None):
        tok = self.peek()
        if want is not None and tok != want or tok == "":
            raise Unsupported(f"expected {want}")
        self.i += 1
        return tok

    def accept(self, tok):
        if self.peek() == tok:
            self.i += 1
            return True
        return False

    def skip_balanced(self, open_, close):
        depth = 0
        while self.peek():
            t = self.take()
            depth += (t == open_) - (t == close)
            if depth == 0:
                return

    def program(self):
        """Find every function and constant array anywhere in the file."""
        functions, constants = {}, []
        k = 0
        while k < len(self.t):
            self.i = k
            if self.kind() == "name" and self.peek(1) == "(" and self.peek() not in ("if", "for", "while", "switch"):
                name = self.take()
                try:
                    params = self.params()
                    while self.peek() not in ("{", ";", ""):
                        if self.take() not in ("throws", "Exception", ","):
                            raise Unsupported("not a definition")
                    if self.peek() == "{":
                        start = self.i
                        try:
                            functions[name] = (params, self.block())
                        except Unsupported:
                            self.i = start
                            self.skip_balanced("{", "}")
                        k = self.i
                        continue
                except Unsupported:
                    pass
            elif self.kind() == "name" and (self.peek(1) == "=" or self.peek(1) == "["):
                name = self.take()
                try:
                    while self.accept("["):
                        while self.peek() and self.take() != "]":
                            pass
                    self.take("=")
                    if self.peek() in ("{", "[") or self.kind() == "str":
                        constants.append((name, self.expr()))
                        k = self.i
                        continue
                except Unsupported:
                    pass
            k += 1
        return functions, constants

    def params(self):
        self.take("(")
        out, last = [], None
        while not self.accept(")"):
            t = self.take()
            if t == ",":
                out.append(last)
                last = None
            elif t in ("[", "]", "*", "&"):
                continue
            elif re.match(r"[A-Za-z_$]", t):
                last = t
            else:
                raise Unsupported("not a parameter list")
        if last and last != "void":
            out.append(last)
        return out

    def block(self):
        self.take("{")
        body = []
        while not self.accept("}"):
            body.append(self.statement())
        return ("block", body)

    def statement(self):
        t = self.peek()
        if t == "{":
            return self.block()
        if self.accept(";"):
            return ("block", [])
        if self.accept("if"):
            self.take("(")
            c = self.expr()
            self.take(")")
            then = self.statement()
            other = self.statement() if self.accept("else") else None
            return ("if", c, then, other)
        if self.accept("while"):
            self.take("(")
            c = self.expr()
            self.take(")")
            return ("while", None, c, None, self.statement())
        if self.accept("for"):
            self.take("(")
            init = None if self.peek() == ";" else self.simple()
            self.take(";")
            cond = None if self.peek() == ";" else self.expr()
            self.take(";")
            step = None if self.peek() == ")" else self.simple()
            self.take(")")
            return ("for", init, cond, step, self.statement())
        if self.accept("return"):
            e = None if self.peek() == ";" else self.expr()
            self.take(";")
            return ("return", e)
        if t in ("break", "continue"):
            self.take()
            self.take(";")
            return (t,)
        s = self.simple()
        self.take(";")
        return s

    def is_declaration(self):
        """Two names in a row (with only * or [] between), or a type word: `a[i] = x` is neither."""
        k, words = 0, 0
        while True:
            if self.kind(k) == "name":
                words, k = words + 1, k + 1
            elif self.peek(k) == "*" and words:
                k += 1
            elif self.peek(k) == "[" and self.peek(k + 1) == "]" and words:
                k += 2
            else:
                return words >= 2 or (words == 1 and self.peek() in TYPES)

    def simple(self):
        if self.is_declaration():
            type_ = []
            while self.peek() in TYPES or (self.kind() == "name" and (
                    self.kind(1) == "name" or self.peek(1) == "*" or (self.peek(1) == "[" and self.peek(2) == "]" and self.kind(3) == "name"))):
                type_.append(self.take())
                while self.peek() in ("*", "[", "]"):
                    self.take()
            decls = []
            while True:
                name = self.take()
                size = None
                while self.accept("["):
                    if self.peek() != "]":
                        size = self.expr()
                    self.take("]")
                init = ("new", size) if size is not None else None
                if self.accept("="):
                    init = self.expr()
                decls.append(("decl", " ".join(w for w in type_ if w not in ("const", "static", "final")), name, init))
                if not self.accept(","):
                    break
            return decls[0] if len(decls) == 1 else ("block", decls)
        if self.peek() in ("++", "--"):
            op = self.take()[0]
            return ("assign", self.unary(), op, ("num", 1))
        target = self.expr()
        if self.peek() in ("++", "--"):
            return ("assign", target, self.take()[0], ("num", 1))
        if self.peek() in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>="):
            op = self.take()[:-1]
            return ("assign", target, op, self.expr())
        return ("expr", target)

    def expr(self, level=0):
        if level == len(BINARY):
            return self.unary()
        left = self.expr(level + 1)
        while self.peek() in BINARY[level]:
            op = self.take()
            left = ("bin", op[:2] if op in ("===", "!==") else op, left, self.expr(level + 1))
        if level == 0 and self.accept("?"):
            a = self.expr()
            self.take(":")
            return ("cond", left, a, self.expr())
        return left

    def unary(self):
        t = self.peek()
        if t in ("!", "-", "~"):
            self.take()
            return ("un", t, self.unary())
        if t in ("+", "*", "&"):
            self.take()
            return self.unary()
        if t == "(" and self.peek(1) in TYPES:
            self.take()
            words = []
            while self.peek() != ")":
                words.append(self.take())
            self.take(")")
            return ("cast", " ".join(w for w in words if w != "*"), self.unary())
        return self.postfix(self.primary())

    def primary(self):
        kind, t = self.kind(), self.take()
        if kind == "num":
            body = t.rstrip("uUlL")
            return ("num", int(body, 8) if len(body) > 1 and body[0] == "0" and body[1].isdigit() else int(body, 0))
        if kind == "str":
            return ("str", unquote(t))
        if kind == "chr":
            return ("num", ord(unquote(t)[0]))
        if t == "(":
            e = self.expr()
            self.take(")")
            return e
        if t in ("{", "["):
            close = "}" if t == "{" else "]"
            items = []
            while not self.accept(close):
                items.append(self.expr())
                self.accept(",")
            return ("arr", items)
        if t == "new":
            type_ = self.take()
            if self.accept("["):
                if self.accept("]"):
                    return self.primary()
                size = self.expr()
                self.take("]")
                return ("new", size)
            self.take("(")
            arg = self.expr()
            self.take(")")
            return ("method", type_, None, [arg])
        if t in ("true", "false"):
            return ("num", int(t == "true"))
        if kind == "name":
            return ("var", t)
        raise Unsupported("expression " + t)

    def postfix(self, e):
        while True:
            if self.accept("["):
                i = self.expr()
                self.take("]")
                e = ("index", e, i)
            elif self.peek() == "(" and e[0] == "var":
                e = ("method", e[1], None, self.arguments())
            elif self.peek() in (".", "->"):
                self.take()
                name = self.take()
                if self.peek() == "(":
                    args = self.arguments()
                    if e == ("var", "Arrays"):
                        e = ("method", "Arrays." + name, None, args)
                    elif e == ("var", "String"):
                        e = ("method", name, None, args)
                    else:
                        e = ("method", name, e, args)
                elif name == "length":
                    e = ("len", e)
                else:
                    e = ("var", name)
            else:
                return e

    def arguments(self):
        self.take("(")
        args = []
        while not self.accept(")"):
            args.append(self.expr())
            self.accept(",")
        return args


# ---- Python front end ------------------------------------------------------------------------
PYOPS = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "/", ast.Mod: "%", ast.BitAnd: "&", ast.BitOr: "|",
         ast.BitXor: "^", ast.LShift: "<<", ast.RShift: ">>", ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.Gt: ">",
         ast.LtE: "<=", ast.GtE: ">="}


def pe(n):
    if isinstance(n, ast.Constant):
        if isinstance(n.value, bytes):
            return ("arr", [("num", b) for b in n.value])
        return ("str", n.value) if isinstance(n.value, str) else ("num", int(n.value or 0))
    if isinstance(n, ast.Name):
        return ("var", n.id)
    if isinstance(n, (ast.List, ast.Tuple)):
        return ("arr", [pe(x) for x in n.elts])
    if isinstance(n, ast.BinOp):
        return ("bin", PYOPS[type(n.op)], pe(n.left), pe(n.right))
    if isinstance(n, ast.BoolOp):
        out = pe(n.values[0])
        for v in n.values[1:]:
            out = ("bin", "&&" if isinstance(n.op, ast.And) else "||", out, pe(v))
        return out
    if isinstance(n, ast.UnaryOp):
        return ("un", {ast.Not: "!", ast.USub: "-", ast.Invert: "~"}[type(n.op)], pe(n.operand))
    if isinstance(n, ast.Compare) and len(n.ops) == 1:
        return ("bin", PYOPS[type(n.ops[0])], pe(n.left), pe(n.comparators[0]))
    if isinstance(n, ast.IfExp):
        return ("cond", pe(n.test), pe(n.body), pe(n.orelse))
    if isinstance(n, ast.Subscript):
        if isinstance(n.slice, ast.Slice):
            return ("slice", pe(n.value), *(pe(x) if x else None for x in (n.slice.lower, n.slice.upper, n.slice.step)))
        return ("index", pe(n.value), pe(n.slice))
    if isinstance(n, (ast.ListComp, ast.GeneratorExp)) and len(n.generators) == 1 and not n.generators[0].ifs:
        g = n.generators[0]
        names = [t.id for t in (g.target.elts if isinstance(g.target, ast.Tuple) else [g.target])]
        return ("comp", pe(n.elt), names, pe(g.iter))
    if isinstance(n, ast.Call) and not n.keywords:
        args = [pe(a) for a in n.args]
        if isinstance(n.func, ast.Name):
            return ("method", n.func.id, None, args)
        if n.func.attr == "join":
            return ("method", "join_", args[0], [])
        return ("method", n.func.attr, pe(n.func.value), args)
    raise Unsupported(type(n).__name__)


def unpack(target, value):
    """for x in ... and for i, x in ...: the assignments that give the loop names their values."""
    if isinstance(target, ast.Name):
        return [("assign", ("var", target.id), "", value)]
    return [a for j, t in enumerate(target.elts) for a in unpack(t, ("index", value, ("num", j)))]


def ps(n):
    if isinstance(n, list):
        return ("block", [ps(x) for x in n])
    if isinstance(n, ast.Assign) and len(n.targets) == 1:
        return ("assign", pe(n.targets[0]), "", pe(n.value))
    if isinstance(n, ast.AugAssign):
        return ("assign", pe(n.target), PYOPS[type(n.op)], pe(n.value))
    if isinstance(n, ast.Return):
        return ("return", pe(n.value) if n.value else None)
    if isinstance(n, ast.If):
        return ("if", pe(n.test), ps(n.body), ps(n.orelse) if n.orelse else None)
    if isinstance(n, ast.For) and isinstance(n.target, (ast.Name, ast.Tuple)) and not n.orelse:
        k = f"__k{n.lineno}"
        seq = f"__s{n.lineno}"
        return ("block", [("assign", ("var", seq), "", pe(n.iter)), ("assign", ("var", k), "", ("num", 0)),
                          ("for", None, ("bin", "<", ("var", k), ("len", ("var", seq))), ("assign", ("var", k), "+", ("num", 1)),
                           ("block", [*unpack(n.target, ("index", ("var", seq), ("var", k))), ps(n.body)]))])
    if isinstance(n, ast.Expr):
        return ("expr", pe(n.value))
    if isinstance(n, ast.Break):
        return ("break",)
    if isinstance(n, ast.Continue):
        return ("continue",)
    if isinstance(n, ast.Pass):
        return ("block", [])
    raise Unsupported(type(n).__name__)


def python_program(text):
    tree = ast.parse(text)
    functions, constants = {}, []
    for n in tree.body:
        try:
            if isinstance(n, ast.FunctionDef):
                functions[n.name] = ([a.arg for a in n.args.args], ps(n.body))
            elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                constants.append((n.targets[0].id, pe(n.value)))
        except (Unsupported, KeyError):
            pass
    return functions, constants


# ---- solving ---------------------------------------------------------------------------------
def lengths(text):
    found = [int(x) for x in re.findall(r"(?:length\(\)|\.length|strlen\([^)]*\)|len\([^)]*\))\s*(?:!=|==)\s*(\d+)", text)]
    return [n for n in dict.fromkeys(found) if 1 <= n <= 100] or list(range(1, 65))


def solve(functions, constants, name, n):
    chars = [z3.BitVec(f"c{i}", 32) for i in range(n)]
    machine = Machine(functions, constants)
    result = machine.call(name, [list(chars)])
    if result is None or isinstance(result, (list, str)):
        raise Unsupported("no yes-or-no answer")
    goal = truth(result)
    if goal is False or goal is True:
        return []
    s = z3.Solver()
    s.set("timeout", 30000)
    s.add(goal, *machine.constraints, *[z3.And(c >= 32, c <= 126) for c in chars])
    found = []
    while len(found) < 2 and s.check() == z3.sat:
        m = s.model()
        values = [m.eval(c, model_completion=True).as_long() for c in chars]
        found.append("".join(map(chr, values)))
        s.add(z3.Or([c != v for c, v in zip(chars, values)]))
    return found


def accepts(text, python, candidates):
    """Run known inputs through the file's check functions. True: accepted. False: every attempt is
    refused. None: the interpreter cannot tell."""
    try:
        functions, constants = python_program(text) if python else C(text).program()
    except (Unsupported, SyntaxError, IndexError, RecursionError):
        return None
    refused = unknown = False
    for name, (params, _) in functions.items():
        if len(params) != 1 or name == "main" or not re.search(r"(?i)check|valid|verify|test|pass|flag|auth", name):
            continue
        for value in candidates:
            try:
                result = Machine(functions, constants).call(name, [[ord(c) for c in value]])
                result = None if result is None or isinstance(result, (list, str)) else truth(result)
                if result is not None and not isinstance(result, bool):
                    s = z3.simplify(result)
                    result = True if z3.is_true(s) else False if z3.is_false(s) else None
            except Exception:  # anything the interpreter cannot do means "cannot tell"
                result = None
            if result is True:
                return True
            refused, unknown = refused or result is False, unknown or result is None
    return False if refused and not unknown else None


def report(value, desc, name):
    why = f"inverted the function {name} in the source"
    if re.search(r"[A-Za-z0-9_]{2,20}\{.*\}", value):
        print(f"GATE-FLAG: {value}  ({why})")
        return
    m = re.search(r"(?i)flag format\s*:?\s*([A-Za-z0-9_]+)\{", desc) or re.search(r"([A-Za-z0-9_]*(?:CTF|ctf|flag)[A-Za-z0-9_]*)\{", desc)
    word = m.group(1) if m else "picoCTF" if re.search(r"(?i)picoctf", desc) else None
    if word:
        print(f"GATE-FLAG: {word}{{{value}}}  ({why})")
    else:
        print(f"GATE-NOTE: {why}: {value}")


def main():
    path = sys.argv[1]
    text = open(path, encoding="utf-8", errors="replace").read(400_000)
    low = path.lower()
    if not low.endswith((".java", ".c", ".cpp", ".js", ".py", ".cs")):
        return
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, lambda *_: sys.exit(print("GATE-NOTE: inversion stopped after 900 s")))
        signal.alarm(900)
    desc_path = os.path.join(os.path.dirname(path), "description.txt")
    desc = open(desc_path, errors="replace").read(20_000) if os.path.exists(desc_path) else ""
    if os.path.exists("ctfa-facts.txt"):
        desc += "\n" + open("ctfa-facts.txt", errors="replace").read(100_000)
    try:
        functions, constants = python_program(text) if low.endswith(".py") else C(text).program()
    except (Unsupported, SyntaxError, IndexError, RecursionError) as e:
        print(f"GATE-NOTE: could not read the source: {type(e).__name__}")
        return
    names = [n for n, (p, _) in functions.items() if len(p) == 1 and n != "main"]
    names.sort(key=lambda n: not re.search(r"(?i)check|valid|verify|test|pass|flag|auth", n))
    for name in names[:6]:
        for n in lengths(text):
            try:
                found = solve(functions, constants, name, n)
            except (Unsupported, z3.Z3Exception, TypeError, ValueError, IndexError, KeyError, RecursionError, ZeroDivisionError) as e:
                if n == lengths(text)[-1]:
                    print(f"GATE-NOTE: could not invert {name}: {e}")
                continue
            if len(found) == 1:
                report(found[0], desc, name)
                return
            if found:
                print(f"GATE-NOTE: {name} accepts several inputs, for example {found[0]}")
                return


if __name__ == "__main__":
    main()
