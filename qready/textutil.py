"""Comment stripping that keeps line numbers and string literals.

Algorithm names often live in strings ("RS256", "SHA1withRSA"), so strings are kept.
Comments are replaced by spaces; newlines are always kept, so line N stays line N.
"""

from __future__ import annotations

import re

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


# ---------------------------------------------------------------- string literals and prose

def string_spans(clean: str, language: str) -> list[tuple[int, int]]:
    """(start, end) offsets of string-literal *contents* in comment-stripped text.

    Approximate, per language: double quotes everywhere; single quotes as full strings where the language
    uses them so; backticks in Go/JS; triple quotes in Python. Unterminated strings stop at end of line.
    """
    spans = []
    i, n = 0, len(clean)
    singles = language in SINGLE_QUOTE_STRINGS
    backtick = language in BACKTICK_STRINGS
    while i < n:
        ch = clean[i]
        if language == "python" and clean.startswith(('"""', "'''"), i):
            q = clean[i:i + 3]
            j = clean.find(q, i + 3)
            j = n if j == -1 else j
            spans.append((i + 3, j))
            i = j + 3
        elif ch == '"' or (ch == "'" and singles) or (ch == "`" and backtick):
            j = _end_of_string(clean, i, ch, multiline=(ch == "`"))
            end = j - 1 if j > i + 1 and j <= n and clean[j - 1] == ch else j
            spans.append((i + 1, end))
            i = max(j, i + 1)
        else:
            i += 1
    return spans


def span_at(spans: list[tuple[int, int]], pos: int):
    import bisect
    k = bisect.bisect_right(spans, (pos, float("inf"))) - 1
    if k >= 0 and spans[k][0] <= pos < spans[k][1]:
        return spans[k]
    return None


_TOKEN_SPLIT = re.compile(r"[\s,:;|\[\]{}()=\"'`]+")
_PROSE_WORD = re.compile(r"[a-z]{2,}")
_NOT_PROSE = {"none", "true", "false", "auto", "default", "null", "yes", "no", "on", "off"}


def looks_like_prose(value: str) -> bool:
    """True if a value reads like a sentence rather than an algorithm name or a list of names.

    Algorithm identifiers almost always carry a digit, a hyphen or capitals (RS256, ssh-rsa, X25519, EdDSA).
    A plain lower-case word ("we", "moved", "from", "or") means the string is prose.
    """
    return any(_PROSE_WORD.fullmatch(t) and t not in _NOT_PROSE for t in _TOKEN_SPLIT.split(value))


# English function words. Config directives (bind, ssl, crt, ciphers, alg, kid, groups) are not in this list.
STOPWORDS = {"the", "a", "an", "to", "from", "we", "our", "us", "you", "your", "is", "are", "was", "were", "be", "been",
             "of", "and", "or", "but", "for", "with", "instead", "than", "then", "this", "that", "these", "those", "it",
             "its", "please", "do", "not", "don't", "use", "used", "using", "should", "must", "will", "can", "would",
             "could", "prefer", "preferred", "recommended", "moved", "migrate", "migrated", "deprecated", "keys", "only"}
WINDOW_TOKENS = 4


def prose_around(line: str, start: int, end: int) -> bool:
    """For an unquoted config value: is the match sitting inside a sentence?

    Looks only at the 4 whitespace-separated tokens on each side of the matched token and counts
    English function words. Two or more = prose ("we moved from ssh-rsa to ed25519").
    `bind :443 ssl crt /etc/x.pem ciphers ECDHE-...` and `{alg: RS256, kid: main}` have none.
    """
    tok_start = len(line[:start]) - len(line[:start].split()[-1]) if line[:start] and not line[:start][-1].isspace() else start
    rest = line[end:]
    tok_end = end + (len(rest) - len(rest.lstrip()) if not rest or rest[0].isspace() else len(rest.split()[0]))
    before = line[:tok_start].split()[-WINDOW_TOKENS:]
    after = line[tok_end:].split()[:WINDOW_TOKENS]
    hits = sum(1 for t in before + after if t.strip(".,;:!?'\"()[]{}").lower() in STOPWORDS)
    return hits >= 2
