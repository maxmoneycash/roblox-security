"""
A linear-time Luau tokenizer and block matcher.

The analyses in this package never run regexes over raw source. Everything works
on the token stream this module produces, which buys two things a line-regex
linter cannot have:

  * Strings and comments are tokens, so a rule about `loadstring(` can never
    fire on a comment or a string that merely mentions it.
  * Cost is linear in file size. Real games embed multi-megabyte single-line
    data blobs in ModuleScripts; a backtracking regex over those never returns.

It is a tokenizer plus block structure, not a full parser: enough to find
function bodies, parameters, conditions and statements reliably.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

KEYWORDS = frozenset(
    """and break do else elseif end false for function if in local nil not or
    repeat return then true until while""".split()
)

NAME, KW, NUM, STR, OP, EOF = "name", "kw", "num", "str", "op", "eof"


@dataclass
class Token:
    kind: str
    value: str
    line: int
    # For interpolated strings: identifiers referenced inside `{...}`.
    names: Tuple[str, ...] = ()

    def is_op(self, value: str) -> bool:
        return self.kind == OP and self.value == value

    def is_kw(self, value: str) -> bool:
        return self.kind == KW and self.value == value

    def is_name(self, value: Optional[str] = None) -> bool:
        return self.kind == NAME and (value is None or self.value == value)


@dataclass
class Lexed:
    tokens: List[Token]
    comments: List[Tuple[int, str]]  # (line, text)
    line_count: int
    # function-token index -> index of its closing `end`
    func_end: dict = field(default_factory=dict)
    # index of `if`/`elseif`/`while` token -> index of its `then`/`do`
    cond_end: dict = field(default_factory=dict)
    # index of a block opener (function/if/do/repeat) -> index of its closer
    block_end: dict = field(default_factory=dict)
    # indices of `if` tokens that are if-expressions (no closing `end`)
    if_expr: set = field(default_factory=set)


_WS = re.compile(r"[ \t\r\f\v]+")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUM = re.compile(
    r"0[xX][0-9a-fA-F_]+|0[bB][01_]+|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?"
)
_LONG_OPEN = re.compile(r"\[(=*)\[")
_STR_STOP = {'"': re.compile(r'["\\\n]'), "'": re.compile(r"['\\\n]"), "`": re.compile(r"[`\\]")}
_INTERP_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_OPS3 = ("...", "..=", "//=")
_OPS2 = ("==", "~=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "^=", "..", "::", "->", "//")

# Values longer than this are data blobs; keep a prefix so memory stays bounded.
_MAX_STR_KEEP = 4096


def tokenize(src: str) -> Lexed:
    tokens: List[Token] = []
    comments: List[Tuple[int, str]] = []
    i, n, line = 0, len(src), 1
    append = tokens.append

    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v":
            i = _WS.match(src, i).end()
            continue

        # comments
        if c == "-" and src.startswith("--", i):
            m = _LONG_OPEN.match(src, i + 2)
            if m:
                close = "]" + m.group(1) + "]"
                j = src.find(close, m.end())
                j = n if j < 0 else j + len(close)
                text = src[i:j]
                comments.append((line, text[:400]))
                line += text.count("\n")
                i = j
            else:
                j = src.find("\n", i)
                j = n if j < 0 else j
                comments.append((line, src[i:j][:400]))
                i = j
            continue

        # long strings
        if c == "[":
            m = _LONG_OPEN.match(src, i)
            if m:
                close = "]" + m.group(1) + "]"
                j = src.find(close, m.end())
                end = n if j < 0 else j
                body = src[m.end():end]
                append(Token(STR, body[:_MAX_STR_KEEP], line))
                line += body.count("\n")
                i = n if j < 0 else j + len(close)
                continue

        # quoted / interpolated strings
        if c in "\"'`":
            stop = _STR_STOP[c]
            j = i + 1
            start_line = line
            while True:
                m = stop.search(src, j)
                if not m:
                    j = n
                    break
                ch = m.group()
                if ch == "\\":
                    if src.startswith("\n", m.end()):
                        line += 1
                    j = m.end() + 1
                    continue
                if ch == "\n":
                    if c == "`":
                        j = m.end()  # newlines are counted from the body below
                        continue
                    j = m.start()  # unterminated; stop at newline
                    break
                j = m.end()
                break
            raw = src[i + 1 : j - 1 if j <= n and src[j - 1 : j] == c else j]
            if c == "`":
                line += raw.count("\n") - raw.count("\\\n")
                names: Tuple[str, ...] = ()
                if "{" in raw:
                    inner = " ".join(re.findall(r"\{([^{}]*)\}", raw[:_MAX_STR_KEEP]))
                    names = tuple(
                        w for w in _INTERP_NAME.findall(inner) if w not in KEYWORDS
                    )
                append(Token(STR, raw[:_MAX_STR_KEEP], start_line, names))
            else:
                append(Token(STR, raw[:_MAX_STR_KEEP], start_line))
            i = j
            continue

        m = _NAME.match(src, i)
        if m:
            word = m.group()
            append(Token(KW if word in KEYWORDS else NAME, word, line))
            i = m.end()
            continue

        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = _NUM.match(src, i)
            if m and m.end() > i:
                append(Token(NUM, m.group(), line))
                i = m.end()
                continue

        three = src[i : i + 3]
        if three in _OPS3:
            append(Token(OP, three, line))
            i += 3
            continue
        two = src[i : i + 2]
        if two in _OPS2:
            append(Token(OP, two, line))
            i += 2
            continue
        append(Token(OP, c, line))
        i += 1

    # Pad with EOF tokens so analyses can look a few tokens ahead without bounds checks.
    for _ in range(8):
        append(Token(EOF, "", line))
    lexed = Lexed(tokens=tokens, comments=comments, line_count=line)
    _match_blocks(lexed)
    return lexed


# Tokens after which an `if` is an if-EXPRESSION (`local x = if a then b else c`),
# which has no closing `end`, rather than an if-statement.
_EXPR_PREFIX_OPS = frozenset(
    "= ( , { [ + - * / // % ^ .. == ~= < <= > >= += -= *= /= //= %= ^= ..= # :: ->".split()
)
_EXPR_PREFIX_KW = frozenset(
    ("return", "and", "or", "not", "in", "if", "elseif", "while", "until")
)


def _match_blocks(lexed: Lexed) -> None:
    """Pair every block opener with its closer, tolerating if-expressions."""
    toks = lexed.tokens
    stack: List[Tuple[str, int]] = []  # (kind, token index)
    last_else_kind = "ifstmt"
    pending_cond: List[int] = []  # if/elseif/while indices awaiting then/do

    for i, t in enumerate(toks):
        if t.kind != KW:
            continue
        v = t.value
        if v == "function":
            stack.append(("function", i))
        elif v == "if":
            prev = toks[i - 1] if i else None
            kind = "ifstmt"
            if prev is not None:
                if prev.kind == OP and prev.value in _EXPR_PREFIX_OPS:
                    kind = "ifexpr"
                elif prev.kind == KW and prev.value in _EXPR_PREFIX_KW:
                    kind = "ifexpr"
                elif prev.kind == KW and prev.value == "else":
                    kind = last_else_kind
                elif prev.kind == KW and prev.value == "then":
                    for k, _ in reversed(stack):
                        if k in ("ifstmt", "ifexpr"):
                            kind = k
                            break
            stack.append((kind, i))
            if kind == "ifexpr":
                lexed.if_expr.add(i)
            pending_cond.append(i)
        elif v == "elseif":
            pending_cond.append(i)
        elif v == "then":
            if pending_cond:
                lexed.cond_end[pending_cond.pop()] = i
        elif v == "while":
            pending_cond.append(i)
            stack.append(("while", i))
        elif v == "for":
            stack.append(("for", i))
        elif v == "do":
            # `while c do` / `for ... do` reuse the frame pushed by their keyword.
            if stack and stack[-1][0] in ("while", "for") and stack[-1][1] not in lexed.block_end:
                opener_kind, opener_idx = stack[-1]
                if opener_kind == "while" and pending_cond and pending_cond[-1] == opener_idx:
                    lexed.cond_end[pending_cond.pop()] = i
                stack[-1] = ("loop", opener_idx)
            else:
                stack.append(("do", i))
        elif v == "repeat":
            stack.append(("repeat", i))
        elif v == "else":
            # An if-expression is finished by its `else`; a statement is not.
            if stack and stack[-1][0] == "ifexpr":
                stack.pop()
                last_else_kind = "ifexpr"
            else:
                last_else_kind = "ifstmt"
        elif v == "end":
            while stack and stack[-1][0] == "ifexpr":
                stack.pop()
            if stack:
                kind, idx = stack.pop()
                lexed.block_end[idx] = i
                if kind == "function":
                    lexed.func_end[idx] = i
        elif v == "until":
            while stack and stack[-1][0] != "repeat":
                stack.pop()
            if stack:
                _, idx = stack.pop()
                lexed.block_end[idx] = i
