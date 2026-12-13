"""Comment stripping that keeps line numbers and string literals.

Algorithm names often live in strings ("RS256", "SHA1withRSA"), so strings are kept.
Comments are replaced by spaces; newlines are always kept, so line N stays line N.
"""

from __future__ import annotations

C_LIKE = {"go", "java", "kotlin", "javascript", "typescript", "c", "cpp", "rust", "csharp"}
HASH_COMMENT = {"python", "yaml", "toml", "conf", "ini"}
# Languages where '...' is a full string; elsewhere '...' is a short char literal (or a Rust lifetime).
SINGLE_QUOTE_STRINGS = {"javascript", "typescript", "python", "yaml", "toml", "conf", "ini"}
BACKTICK_STRINGS = {"go", "javascript", "typescript"}


def _blank(s: str) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in s)


def strip_comments(text: str, language: str) -> str:
    if language in C_LIKE:
        return _strip_c_like(text, language)
    if language in HASH_COMMENT:
        return _strip_hash(text, language)
    return text  # json and unknown: nothing to strip


def _strip_c_like(text: str, language: str) -> str:
    out = []
    i, n = 0, len(text)
    single_full = language in SINGLE_QUOTE_STRINGS
    backtick = language in BACKTICK_STRINGS
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(_blank(text[i:j]))
            i = j
        elif ch == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append(_blank(text[i:j]))
            i = j
        elif ch == '"' or (ch == "`" and backtick) or (ch == "'" and single_full):
            j = _end_of_string(text, i, ch, multiline=(ch == "`"))
            out.append(text[i:j])
            i = j
        elif ch == "'":
            # char literal like 'a' or '\n'; otherwise (Rust lifetime) just a quote
            m = text[i:i + 5]
            close = m.find("'", 1)
            if close in (2, 3) or (close == 4 and m[1] == "\\"):
                out.append(text[i:i + close + 1])
                i += close + 1
            else:
                out.append(ch)
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _end_of_string(text: str, i: int, quote: str, multiline: bool) -> int:
    n = len(text)
    j = i + 1
    while j < n:
        c = text[j]
        if c == "\\" and quote != "`":
            j += 2
            continue
        if c == quote:
            return j + 1
        if c == "\n" and not multiline:
            return j  # unterminated on this line: stop, keep scanning next line normally
        j += 1
    return n


def _strip_hash(text: str, language: str) -> str:
    """Strip '#' comments (and ';' full-line comments for ini) outside quotes, line by line."""
    lines = text.split("\n")
    out = []
    for line in lines:
        stripped = line.lstrip()
        if language == "ini" and stripped.startswith(";"):
            out.append(" " * len(line))
            continue
        quote = None
        cut = None
        k = 0
        while k < len(line):
            c = line[k]
            if quote:
                if c == "\\":
                    k += 2
                    continue
                if c == quote:
                    quote = None
            elif c in "\"'":
                quote = c
            elif c == "#" and (k == 0 or line[k - 1] in " \t"):
                cut = k
                break
            k += 1
        out.append(line if cut is None else line[:cut] + " " * (len(line) - cut))
    return "\n".join(out)
