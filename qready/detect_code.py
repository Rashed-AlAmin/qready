"""Find crypto in source code and config text.

Non-Python files: regex rules on comment-stripped text (strings are kept).
Python files: stdlib `ast` for call rules, so imports and `usedforsecurity=False` are exact;
string rules (JWT alg names, TLS suites...) run on the source with comments and docstrings blanked.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize

from . import algorithms
from .model import Finding
from .textutil import looks_like_prose, prose_around, span_at, string_spans, strip_comments

FUNC_PATTERNS = {
    "go": re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)"),
    "rust": re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)"),
    "javascript": re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s*\*?\s*(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)|(\w+)\s*\([^)]*\)\s*\{)"),
    "java": re.compile(r"^\s*(?:(?:public|private|protected|static|final|synchronized|abstract|override|suspend|internal|open)\s+)*(?:fun\s+)?[\w<>\[\],.? ]*?\b(\w+)\s*\([^;]*\)\s*(?:throws [\w., ]+)?\s*(?:[{=:]|$)"),
    "c": re.compile(r"^[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;]*\)\s*\{?\s*$"),
}
FUNC_PATTERNS["typescript"] = FUNC_PATTERNS["javascript"]
FUNC_PATTERNS["kotlin"] = FUNC_PATTERNS["java"]
FUNC_PATTERNS["csharp"] = FUNC_PATTERNS["java"]
FUNC_PATTERNS["cpp"] = FUNC_PATTERNS["c"]
CONTROL_WORDS = {"if", "for", "while", "switch", "catch", "return", "else", "do", "sizeof", "new", "when"}


def _make(rule, algorithm, rel, lineno, language, lines, source, **kw) -> Finding:
    primitive, status = algorithms.lookup(algorithm)
    snippet = lines[lineno - 1].strip()[:200] if 0 < lineno <= len(lines) else ""
    return Finding(
        rule_id=rule.id, algorithm=algorithm, primitive=primitive, status=rule.status or status,
        file=rel, line=lineno, language=language, snippet=snippet, source=source,
        rule_hints={"agility": rule.agility, "interop": rule.interop}, **kw,
    )


def enclosing_function(lines: list[str], lineno: int, language: str) -> str:
    pat = FUNC_PATTERNS.get(language)
    if not pat:
        return "<file>"
    for i in range(lineno - 1, max(-1, lineno - 400), -1):
        m = pat.match(lines[i])
        if m:
            name = next((g for g in m.groups() if g), None)
            if name and name not in CONTROL_WORDS:
                return name
    return "<module>"


def scan_text(text: str, rel: str, language: str, rules, kind: str) -> list[Finding]:
    """Regex rules for any non-Python file (and for Python string rules)."""
    lines = text.split("\n")
    clean = strip_comments(text, language)
    if language == "go":
        clean = resolve_go_aliases(clean)
    elif language in ("java", "kotlin"):
        clean = resolve_java_constants(clean)
    elif language in ("javascript", "typescript"):
        clean = resolve_js_constants(clean)
    return _regex_findings(clean, lines, rel, language, [r for r in rules if r.pattern is not None and not r.calls], kind)


def _regex_findings(clean, lines, rel, language, rules, kind, func_of=None):
    out = []
    starts = [0]
    for ln in clean.split("\n"):
        starts.append(starts[-1] + len(ln) + 1)
    import bisect
    spans = None
    clean_lines = clean.split("\n")
    for rule in rules:
        if not rule.applies_to(language):
            continue
        for m in rule.pattern.finditer(clean):
            lineno = bisect.bisect_right(starts, m.start())
            if rule.value_check:
                if spans is None:
                    spans = string_spans(clean, language)
                sp = span_at(spans, (m.start() + m.end()) // 2)
                if sp is not None:
                    if looks_like_prose(clean[sp[0]:sp[1]]):
                        continue  # algorithm name inside a sentence, e.g. "we moved from ssh-rsa to ed25519"
                elif kind == "config":
                    col = m.start() - starts[lineno - 1]
                    if prose_around(clean_lines[lineno - 1], col, col + (m.end() - m.start())):
                        continue
            alg = rule.algorithm_for(m)
            f = _make(rule, alg, rel, lineno, language, lines, "config" if kind == "config" else "code")
            f.function = func_of(lineno) if func_of else (enclosing_function(lines, lineno, language) if kind == "code" else "<config>")
            out.append(f)
    return out


GO_IMPORT_ALIAS = re.compile(r'^\s*(?:import\s+)?([A-Za-z_]\w*)\s+"((?:crypto|golang\.org/x/crypto)(?:/[\w.]+)+|crypto)"', re.M)
JAVA_CONST = re.compile(r'\b(?:static\s+final|final\s+static|final|const\s+val|val)\s+(?:String\s+)?([A-Za-z_]\w*)\s*(?::\s*String\s*)?=\s*"([^"\n]*)"')


def resolve_go_aliases(clean: str) -> str:
    """`crsa "crypto/rsa"` then `crsa.GenerateKey` -> `rsa.GenerateKey`, so the normal rules apply.

    Only crypto import paths are rewritten. Newlines are untouched, so line numbers stay right.
    """
    for m in GO_IMPORT_ALIAS.finditer(clean):
        alias, pkg = m.group(1), m.group(2).rsplit("/", 1)[-1]
        if alias in ("_", pkg):
            continue
        clean = re.sub(r"(?<![\w.])" + re.escape(alias) + r"\.", pkg + ".", clean)
    return clean


def resolve_java_constants(clean: str) -> str:
    """`static final String ALG = "RSA"` then `getInstance(ALG)` -> `getInstance("RSA")` (same file only)."""
    consts = {m.group(1): m.group(2) for m in JAVA_CONST.finditer(clean)}
    if not consts:
        return clean
    pat = re.compile(r"(\.getInstance\s*\(\s*)([A-Za-z_]\w*)(\s*[,)])")
    return pat.sub(lambda m: f'{m.group(1)}"{consts[m.group(2)]}"{m.group(3)}' if m.group(2) in consts else m.group(0), clean)


JS_CONST = re.compile(r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*(['"`])([^'"`\n]*)\2""")
JS_CALLS = r"(?:generateKeyPair(?:Sync)?|createHash|createHmac|createSign|createVerify|createCipheriv|createCipher|createECDH)"


def resolve_js_constants(clean: str) -> str:
    """`const ALG = 'rsa'` then `generateKeyPairSync(ALG, ...)` -> `generateKeyPairSync('rsa', ...)` (same file only)."""
    consts = {m.group(1): m.group(3) for m in JS_CONST.finditer(clean)}
    if not consts:
        return clean
    pat = re.compile(r"(\b" + JS_CALLS + r"\s*\(\s*)([A-Za-z_$][\w$]*)(\s*[,)])")
    return pat.sub(lambda m: f"{m.group(1)}'{consts[m.group(2)]}'{m.group(3)}" if m.group(2) in consts else m.group(0), clean)


# ---------------------------------------------------------------- Python (AST)

def _blank_python_noncode(text: str, tree: ast.AST | None) -> str:
    """Blank comments (tokenize) and docstrings (AST) while keeping positions."""
    lines = text.split("\n")
    chars = [list(l) for l in lines]

    def blank(sr, sc, er, ec):
        for r in range(sr, er + 1):
            row = chars[r - 1]
            a = sc if r == sr else 0
            b = ec if r == er else len(row)
            for k in range(a, min(b, len(row))):
                row[k] = " "

    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                blank(tok.start[0], tok.start[1], tok.end[0], tok.end[1])
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    if tree is not None:
        for node in ast.walk(tree):
            body = getattr(node, "body", None)
            if isinstance(body, list) and body and isinstance(body[0], ast.Expr) \
                    and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
                d = body[0]
                blank(d.lineno, d.col_offset, d.end_lineno, d.end_col_offset)
    return "\n".join("".join(r) for r in chars)


class _PyVisitor(ast.NodeVisitor):
    def __init__(self):
        self.aliases: dict[str, str] = {}
        self.parents: dict[int, ast.AST] = {}
        self.func_at: dict[int, str] = {}

    def collect(self, tree):
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.aliases[a.asname] = a.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for ln in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                    # inner functions overwrite outer ones because ast.walk is breadth-first
                    self.func_at[ln] = node.name

    def dotted(self, node) -> str | None:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        head = self.aliases.get(node.id, node.id)
        return ".".join([head] + list(reversed(parts)))


def _suffix_match(resolved: str, target: str) -> bool:
    """True if `target` equals the trailing parts of `resolved` or of one of its prefixes.

    `ed25519.Ed25519PrivateKey` matches `cryptography...ed25519.Ed25519PrivateKey.generate`.
    """
    r, t = resolved.split("."), target.split(".")
    if len(t) < 2:
        return False
    for end in range(len(r), len(t) - 1, -1):
        if r[end - len(t):end] == t:
            return True
    return False


def scan_python(text: str, rel: str, rules) -> list[Finding]:
    lines = text.split("\n")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        tree = None
    clean = _blank_python_noncode(text, tree)
    call_rules = [r for r in rules if r.calls and r.applies_to("python")]
    string_rules = [r for r in rules if r.pattern is not None and not r.calls and r.applies_to("python")]

    out: list[Finding] = []
    if tree is None:
        # Python 2 or broken file: fall back to regex on the last two name parts of each call rule.
        for rule in call_rules:
            for target in rule.calls:
                name = target.split("(")[0]
                pat = re.compile(r"\b" + re.escape(".".join(name.split(".")[-2:])) + r"\b")
                for m in pat.finditer(clean):
                    lineno = clean.count("\n", 0, m.start()) + 1
                    f = _make(rule, rule.algorithm_for(call_name=name), rel, lineno, "python", lines, "code")
                    f.function = enclosing_function(lines, lineno, "python")
                    out.append(f)
        out += _regex_findings(clean, lines, rel, "python", string_rules, "code", func_of=lambda ln: "<module>")
        return out

    v = _PyVisitor()
    v.collect(tree)
    func_of = lambda ln: v.func_at.get(ln, "<module>")
    simple = [(r, t) for r in call_rules for t in r.calls if "(" not in t]
    with_arg = [(r, t.split("(")[0], t.split("(")[1].rstrip(")").lower()) for r in call_rules for t in r.calls if "(" in t]

    for node in ast.walk(tree):
        if isinstance(node, (ast.Attribute, ast.Name)) and not isinstance(v.parents.get(id(node)), ast.Attribute):
            name = v.dotted(node)
            if not name:
                continue
            parent = v.parents.get(id(node))
            is_call = isinstance(parent, ast.Call) and parent.func is node
            for rule, target in simple:
                if rule.call_only and not is_call:
                    continue
                if _suffix_match(name, target):
                    f = _make(rule, rule.algorithm_for(call_name=name), rel, node.lineno, "python", lines, "python-ast")
                    f.function = func_of(node.lineno)
                    if is_call:
                        f.usedforsecurity_false = _has_usedforsecurity_false(parent)
                    out.append(f)
                    break
        if isinstance(node, ast.Call) and with_arg:
            name = v.dotted(node.func)
            if not name or not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
                continue
            arg = node.args[0].value.lower().replace("-", "").replace("_", "")
            for rule, target, want in with_arg:
                if _suffix_match(name, target) and arg == want:
                    f = _make(rule, rule.algorithm_for(call_name=name), rel, node.lineno, "python", lines, "python-ast")
                    f.function = func_of(node.lineno)
                    f.usedforsecurity_false = _has_usedforsecurity_false(node)
                    out.append(f)
    out += _regex_findings(clean, lines, rel, "python", string_rules, "code", func_of=func_of)
    return out


def _has_usedforsecurity_false(call: ast.Call) -> bool:
    return any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and k.value.value is False
               for k in call.keywords)
