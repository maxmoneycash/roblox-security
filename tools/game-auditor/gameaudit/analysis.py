"""
The analysis engine.

For every server-side remote handler it finds, the engine treats each argument
after `player` as attacker-controlled and follows it through the handler body:

    remote.OnServerEvent:Connect(function(player, itemId, amount)
        if amount <= 0 then return end          -- guard: range (reject-style)
        local price = Prices[itemId]            -- allowlist lookup
        stats.Coins.Value -= price * amount     -- sink: economy write
    end)

It records which guards each value passed (type check, range check, allowlist
lookup, validator call, ...) and what it eventually reaches (a currency write, a
DataStore call, a method on a client-supplied Instance, a loop bound, ...). A
finding names the exact parameter, the sink line, and what was missing.

This is deliberately a flow-insensitive-within-branches, single-file analysis.
It under-approximates in places (see README: Honest limits) but every finding it
does emit points at a concrete parameter reaching a concrete sink.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .inputs import CLIENT, MODULE, SERVER, Script
from .lexer import EOF, KW, NAME, NUM, OP, STR, Lexed, Token, tokenize


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


HB = "docs/handbook/"
RULES: Dict[str, Tuple[str, str]] = {
    # id: (short title, handbook chapter)
    "AE001": ("Unvalidated remote argument reaches a sensitive sink", HB + "03-remote-security.md"),
    "AE002": ("Remote argument is used without validation", HB + "03-remote-security.md"),
    "AE003": ("Client script writes a currency/leaderstats value", HB + "04-economy-and-duping.md"),
    "AE004": ("loadstring executes strings as code", HB + "01-exploit-taxonomy.md"),
    "AE005": ("require() of a raw asset ID", HB + "07-scams-and-social-engineering.md"),
    "AE006": ("Client-only API used in a server script", HB + "02-client-server-trust.md"),
    "AE007": ("FilteringEnabled disabled", HB + "02-client-server-trust.md"),
    "AE008": ("Hard-coded secret in source", HB + "02-client-server-trust.md"),
    "AE009": ("Remote argument reaches an outbound request", HB + "03-remote-security.md"),
    "AE010": ("Permission check compares a username", HB + "03-remote-security.md"),
    "AE011": ("Network ownership handed to a client", HB + "00-threat-model.md"),
    "AE012": ("Numeric guard does not reject NaN", HB + "03-remote-security.md"),
    "AE013": ("Server acts on a client-supplied Instance without an ownership check", HB + "02-client-server-trust.md"),
    "AE014": ("Client chooses the target player with no authorization check", HB + "03-remote-security.md"),
    "AE015": ("Client-controlled loop bound, size, or delay", HB + "01-exploit-taxonomy.md"),
    "AE016": ("Unvalidated client data relayed to other clients", HB + "03-remote-security.md"),
    "AE017": ("Client-controlled storage key", HB + "04-economy-and-duping.md"),
    "AE018": ("Obfuscation or backdoor signature", HB + "07-scams-and-social-engineering.md"),
    "AE019": ("Loads code or assets at runtime", HB + "07-scams-and-social-engineering.md"),
    "AE020": ("Check-then-act across a yield", HB + "04-economy-and-duping.md"),
    "AE021": ("Server waits on a client (InvokeClient)", HB + "03-remote-security.md"),
}


@dataclass
class Finding:
    rule: str
    severity: Severity
    path: str
    line: int
    message: str
    snippet: str = ""
    param: str = ""
    handler: str = ""
    related: List[Tuple[int, str]] = field(default_factory=list)  # (line, note)
    suggestion: str = ""

    @property
    def title(self) -> str:
        return RULES[self.rule][0]

    @property
    def handbook(self) -> str:
        return RULES[self.rule][1]

    def fingerprint(self) -> str:
        norm = re.sub(r"\s+", " ", self.snippet).strip()
        return f"{self.rule}|{self.path}|{self.param}|{norm}"

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity.label,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "snippet": self.snippet,
            "param": self.param,
            "handler": self.handler,
            "related": [{"line": l, "note": n} for l, n in self.related],
            "handbook": self.handbook,
            "suggestion": self.suggestion,
        }


@dataclass
class ParamInfo:
    name: str
    annotation: str = ""
    status: str = "unused"  # unused | validated | unvalidated | flagged
    inferred: str = ""


@dataclass
class Handler:
    kind: str  # event | invoke | knit
    label: str
    remote_expr: str
    path: str
    line: int
    func_idx: int
    params: List[ParamInfo]
    body: Tuple[int, int]
    player: str = ""


@dataclass
class FileResult:
    findings: List[Finding] = field(default_factory=list)
    handlers: List[Handler] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #

REL_OPS = frozenset(("<", "<=", ">", ">="))
EQ_OPS = frozenset(("==", "~="))
ARITH_OPS = frozenset(("+", "-", "*", "/", "//", "%", "^"))
ASSIGN_OPS = frozenset(("=", "+=", "-=", "*=", "/=", "//=", "%=", "^=", "..="))

TRANSPARENT = frozenset(
    ("floor", "ceil", "abs", "round", "min", "max", "len", "lower", "upper", "sign", "sqrt", "unpack", "pack")
)
COERCE = frozenset(("tonumber", "tostring"))
# Functions whose result is still the client's data, just reshaped. The result of
# any OTHER call is server-computed: `Enemies.position(id)` returns server state
# that the client merely selected, not a value the client controls.
PASS_THROUGH = frozenset(
    (
        "tonumber", "tostring", "floor", "ceil", "abs", "round", "min", "max", "sign", "sqrt", "clamp",
        "new", "sub", "lower", "upper", "format", "rep", "split", "gsub", "concat", "unpack", "pack",
        "reverse", "byte", "char", "JSONDecode", "clone", "Lerp", "lerp", "Angles", "lookAt",
        "fromOrientation", "fromEulerAnglesXYZ", "select", "rawget", "freeze", "len",
    )
)
LOOKUP_METHODS = frozenset(
    (
        "FindFirstChild", "WaitForChild", "FindFirstChildOfClass", "FindFirstChildWhichIsA",
        "FindFirstAncestor", "GetAttribute", "GetPlayerByUserId", "GetPlayerFromCharacter",
        "find", "GetNameFromUserIdAsync",
    )
)
READONLY_METHODS = frozenset(
    (
        "IsA", "IsDescendantOf", "IsAncestorOf", "GetChildren", "GetDescendants", "GetAttribute",
        "GetAttributes", "GetFullName", "FindFirstChild", "FindFirstChildOfClass",
        "FindFirstChildWhichIsA", "FindFirstAncestor", "WaitForChild", "GetPivot", "GetBoundingBox",
        "sub", "len", "lower", "upper", "match", "gmatch", "find", "split", "gsub", "format", "byte",
        "Dot", "Cross", "Lerp", "FuzzyEq", "Inverse", "ToObjectSpace", "ToWorldSpace",
        "PointToObjectSpace", "PointToWorldSpace", "GetComponents", "ToOrientation", "Clone",
        "IsInGroup", "GetRankInGroup", "IsFriendsWith", "GetState", "GetMass", "GetTags", "HasTag",
    )
)
MUTATING_METHODS = frozenset(
    (
        "Destroy", "Remove", "ClearAllChildren", "TakeDamage", "Kick", "BreakJoints", "LoadCharacter",
        "PivotTo", "MoveTo", "SetPrimaryPartCFrame", "SetAttribute", "SetNetworkOwner", "Fire",
        "EquipTool", "UnequipTools", "ChangeState", "ApplyImpulse", "ApplyAngularImpulse",
        "SetStateEnabled", "AddTag", "RemoveTag", "Play", "Stop", "Activate", "Deactivate",
        "TranslateBy", "ScaleTo", "Sit", "Move", "AddAccessory", "RemoveAccessories",
    )
)
DATASTORE_METHODS = frozenset(("SetAsync", "UpdateAsync", "IncrementAsync", "RemoveAsync", "GetAsync"))
OUTBOUND_METHODS = frozenset(
    ("PostAsync", "RequestAsync", "PublishAsync", "Teleport", "TeleportAsync", "TeleportToPlaceInstance",
     "TeleportToPrivateServer")
)
RELAY_METHODS = frozenset(("FireAllClients", "FireClient"))
SIZE_CALLEES = frozenset(("string.rep", "table.create", "task.wait", "wait", "task.delay", "buffer.create"))
FILTER_NAMES = frozenset(
    ("FilterStringAsync", "FilterStringForBroadcast", "GetNonChatStringForBroadcastAsync",
     "GetChatForUserAsync", "GetNonChatStringForUserAsync")
)
YIELD_NAMES = frozenset(("wait", "WaitForChild", "Wait", "InvokeClient", "InvokeServer", "yield"))

_ECON_WORDS = frozenset(
    """leaderstats cash coin coins money gem gems gold credit credits currency robux bucks balance
    wallet point points token tokens xp exp level inventory price cost stats diamonds diamond
    wins kills score""".split()
)
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


def is_economy(text: str) -> bool:
    """True when an identifier in `text` names a currency or progression value."""
    return any(w.lower() in _ECON_WORDS for w in _WORD.findall(text))


SENSITIVE_FN = re.compile(
    r"(?i)^(give|grant|award|add|increment|incr|set|spend|charge|deduct|pay|purchase|buy|sell|"
    r"reward|damage|heal|teleport|kick|ban|spawn|equip|unlock|save|update|remove|delete|destroy|"
    r"transfer|trade|claim|redeem|upgrade|craft|apply|change|take|drop|place|build|promote)"
)
VALIDATOR_FN = re.compile(
    r"(?i)^(assert|expect|check|validate|valid|verify|ensure|sanitize|sanitise|typecheck|guard|"
    r"is[A-Z_]|can[A-Z_]|has[A-Z_]|owns|allowed)"
)
_GATE_WORD = re.compile(
    r"(?i)(admin|owner|moderator|\bmod\b|rank|permission|role|group|allowed|whitelist|staff|developer|"
    r"canmanage|isdev|creator)"
)
STRONG_KINDS = frozenset(("type", "range", "enum", "allow", "call", "assert", "coerce", "clamp"))
OWNERSHIP_KINDS = frozenset(("enum", "allow", "call", "assert"))
BOUND_KINDS = frozenset(("range", "clamp", "enum", "allow"))


# --------------------------------------------------------------------------- #
# Token helpers
# --------------------------------------------------------------------------- #

def _can_end_expr(t: Token) -> bool:
    if t.kind in (NAME, NUM, STR):
        return True
    if t.kind == OP:
        return t.value in (")", "]", "}", "...")
    return t.kind == KW and t.value in ("end", "true", "false", "nil")


_STOP_KW = frozenset(
    ("local", "if", "elseif", "else", "then", "end", "for", "while", "do", "repeat", "until", "return", "break")
)


def _skip_params(T: List[Token], i: int, limit: int) -> int:
    """`i` is a `function` keyword. Return the index just past its `)`."""
    k = i + 1
    while k < limit and not T[k].is_op("("):
        k += 1
    depth = 0
    while k < limit:
        if T[k].is_op("("):
            depth += 1
        elif T[k].is_op(")"):
            depth -= 1
            if depth == 0:
                return k + 1
        k += 1
    return limit


def _stmt_end(T: List[Token], i: int, limit: int, lx: Lexed) -> int:
    depth = 0
    ifx = 0
    j = i
    while j < limit:
        t = T[j]
        if t.kind == OP:
            v = t.value
            if v in ("(", "[", "{"):
                depth += 1
            elif v in (")", "]", "}"):
                if depth == 0:
                    return j
                depth -= 1
            elif v == ";" and depth == 0:
                return j
        elif t.kind == KW:
            v = t.value
            if v == "function":
                return _skip_params(T, j, limit)
            if v == "if" and j in lx.if_expr:
                ifx += 1
            elif ifx and v in ("then", "elseif"):
                pass
            elif ifx and v == "else":
                ifx -= 1
            elif v in _STOP_KW and j > i:
                return j
        if (
            j > i
            and depth == 0
            and ifx == 0
            and t.kind == NAME
            and t.line > T[j - 1].line
            and _can_end_expr(T[j - 1])
        ):
            return j
        j += 1
    return limit


def _segments(T: List[Token], s: int, e: int, lx: Lexed) -> Iterator[Tuple[str, int, int, str]]:
    """Yield (kind, start, end, keyword) for each simple statement, in order.

    Nested function bodies are flattened into the same stream: a closure inside
    a handler sees the handler's tainted values.
    """
    i = s
    while i < e:
        t = T[i]
        if t.kind == KW:
            v = t.value
            if v in ("if", "elseif", "while") and i not in lx.if_expr:
                ce = lx.cond_end.get(i)
                if ce is None or ce > e:
                    i += 1
                    continue
                yield ("cond", i + 1, ce, v)
                i = ce + 1
                continue
            if v == "until":
                j = _stmt_end(T, i + 1, e, lx)
                yield ("cond", i + 1, j, v)
                i = max(j, i + 1)
                continue
            if v == "local":
                if T[i + 1].is_kw("function"):
                    i += 1
                    continue
                j = _stmt_end(T, i + 1, e, lx)
                yield ("local", i + 1, j, v)
                i = max(j, i + 1)
                continue
            if v == "function":
                i = _skip_params(T, i, e)
                continue
            if v == "return":
                j = _stmt_end(T, i + 1, e, lx)
                yield ("return", i + 1, j, v)
                i = max(j, i + 1)
                continue
            if v == "for":
                k = i + 1
                while k < e and not T[k].is_kw("do"):
                    k += 1
                yield ("for", i + 1, k, v)
                i = k + 1
                continue
            i += 1
            continue
        if t.kind == OP and t.value in (")", "]", "}", ",", ";", ":", "."):
            i += 1
            continue
        if t.kind == EOF:
            break
        j = _stmt_end(T, i, e, lx)
        if j <= i:
            j = i + 1
        yield ("expr", i, j, "")
        i = j


def _chain(T: List[Token], k: int) -> Tuple[str, int]:
    """T[k] starts a reference. Return (dotted path, index after the path)."""
    parts = [T[k].value]
    j = k + 1
    while T[j].is_op(".") and T[j + 1].kind == NAME and not T[j + 2].is_op("("):
        parts.append(T[j + 1].value)
        j += 2
    return ".".join(parts), j


def _callee_before(T: List[Token], open_idx: int) -> str:
    """Text of the callee expression immediately before `(` at open_idx."""
    j = open_idx - 1
    parts: List[str] = []
    while j >= 0:
        t = T[j]
        if t.kind == NAME:
            parts.append(t.value)
            prev = T[j - 1] if j else None
            if prev is not None and prev.kind == OP and prev.value in (".", ":"):
                parts.append(prev.value)
                j -= 2
                continue
        break
    return "".join(reversed(parts))


def _text(T: List[Token], a: int, b: int, limit: int = 40) -> str:
    out = []
    for t in T[a : min(b, a + limit)]:
        if t.kind == STR:
            out.append('"' + t.value[:24] + '"')
        else:
            out.append(t.value)
    s = " ".join(out)
    s = re.sub(r"\s*([.:(\[\])])\s*", r"\1", s)
    s = s.replace("( ", "(").replace(" ,", ",")
    return s


def _find_assign(T: List[Token], a: int, b: int) -> int:
    depth = 0
    for j in range(a, b):
        t = T[j]
        if t.kind == OP:
            if t.value in ("(", "[", "{"):
                depth += 1
            elif t.value in (")", "]", "}"):
                depth -= 1
            elif depth == 0 and t.value in ASSIGN_OPS:
                return j
        elif t.kind == KW and t.value == "function":
            break
    return -1


# --------------------------------------------------------------------------- #
# Taint state
# --------------------------------------------------------------------------- #

class VarState:
    __slots__ = ("origin", "kinds", "reject_line", "line")

    def __init__(self, origin: str, kinds: Optional[Set[str]] = None, reject_line: int = 0, line: int = 0):
        self.origin = origin
        self.kinds: Set[str] = set(kinds or ())
        self.reject_line = reject_line
        self.line = line

    def copy(self) -> "VarState":
        return VarState(self.origin, set(self.kinds), self.reject_line, self.line)

    @property
    def validated(self) -> bool:
        return bool(self.kinds & STRONG_KINDS)

    @property
    def owned(self) -> bool:
        return bool(self.kinds & OWNERSHIP_KINDS)


class Pick:
    """A server object selected by a client-supplied key (e.g. Players[name])."""

    __slots__ = ("kind", "origin", "line", "authorized", "reported")

    def __init__(self, kind: str, origin: str, line: int):
        self.kind = kind
        self.origin = origin
        self.line = line
        self.authorized = False
        self.reported = False


class Ref:
    __slots__ = ("k", "path", "end", "state", "frames")

    def __init__(self, k, path, end, state, frames):
        self.k = k
        self.path = path
        self.end = end
        self.state = state
        self.frames = frames  # list of (bracket, callee, argidx)

    def call(self) -> Tuple[str, int]:
        """Innermost enclosing call that is not a transparent wrapper."""
        for bracket, callee, argidx, _open in reversed(self.frames):
            if bracket != "(" or not callee:
                continue
            last = re.split(r"[.:]", callee)[-1]
            if last in TRANSPARENT:
                continue
            return callee, argidx
        return "", -1

    def in_index(self) -> bool:
        return bool(self.frames) and self.frames[-1][0] == "["


@dataclass
class Unit:
    """One tokenized script plus the lookups other scripts need from it."""

    script: Script
    lx: Lexed
    lines: List[str]
    aliases: Dict[str, str]  # local name -> service name
    funcs: Dict[str, int]  # function name -> index of its `function` token
    requires: Dict[str, str]  # local name -> required module name
    local_names: Dict[str, str]  # local name -> last name/string in its initializer
    module: str = ""


class Shared:
    """State shared by a handler analysis and the calls it follows."""

    def __init__(self, handler: Handler, index: Dict[str, List[Unit]]):
        self.handler = handler
        self.index = index
        self.findings: List[Finding] = []
        self.seen: Set[Tuple[str, str, str, int]] = set()
        self.validated: Dict[str, bool] = {}
        self.direct_use: Dict[str, Tuple[str, int]] = {}
        self.passed_to: Dict[str, Tuple[str, str, int]] = {}
        self.flagged: Set[str] = set()
        self.followed: Set[Tuple[str, int, int, str]] = set()
        self.has_filter = False


class FlowAnalyzer:
    MAX_DEPTH = 3

    def __init__(self, unit: Unit, shared: Shared, body: Tuple[int, int], player: str,
                 depth: int = 0, via: str = ""):
        self.unit = unit
        self.lx = unit.lx
        self.T = unit.lx.tokens
        self.lines = unit.lines
        self.aliases = unit.aliases
        self.shared = shared
        self.body = body
        self.player = player
        self.depth = depth
        self.via = via
        self.vars: Dict[str, VarState] = {}
        self.picks: Dict[str, Pick] = {}
        self.caller_gated = False

    # -- plumbing -----------------------------------------------------------

    def snippet(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()[:200]
        return ""

    def emit(self, rule: str, sev: Severity, line: int, message: str, origin: str, related=None):
        key = (rule, origin, self.unit.script.path, line)
        if key in self.shared.seen:
            return
        self.shared.seen.add(key)
        self.shared.flagged.add(origin)
        if self.via:
            message += f" (Reached from the `{self.shared.handler.label}` remote through {self.via}.)"
        shown = [(l, f"{self.snippet(l)[:90]}   <-- {note}") for l, note in (related or [])]
        self.shared.findings.append(
            Finding(
                rule=rule, severity=sev, path=self.unit.script.path, line=line, message=message,
                snippet=self.snippet(line), param=origin, handler=self.shared.handler.label,
                related=shown,
            )
        )

    def mark(self, st: VarState, kind: str):
        st.kinds.add(kind)
        if kind in STRONG_KINDS:
            self.shared.validated[st.origin] = True

    def used(self, st: VarState, line: int):
        self.shared.direct_use.setdefault(st.origin, (self.unit.script.path, line))

    def state_for(self, path: str) -> Optional[VarState]:
        st = self.vars.get(path)
        if st is not None:
            return st
        parts = path.split(".")
        for n in range(len(parts) - 1, 0, -1):
            base = self.vars.get(".".join(parts[:n]))
            if base is not None:
                # A field of a client table is as untrusted as the table: knowing
                # the value is a table says nothing about what is inside it.
                drop = {"tabletype", "weak"}
                if "tabletype" in base.kinds:
                    drop.add("type")
                child = VarState(base.origin, {k for k in base.kinds if k not in drop}, base.reject_line, base.line)
                self.vars[path] = child
                return child
        return None

    def scan(self, a: int, b: int) -> List[Ref]:
        T = self.T
        refs: List[Ref] = []
        frames: List[List] = []
        j = a
        while j < b:
            t = T[j]
            if t.kind == OP:
                v = t.value
                if v == "(":
                    frames.append(["(", _callee_before(T, j), 0, j])
                elif v == "[":
                    frames.append(["[", "", 0, j])
                elif v == "{":
                    frames.append(["{", "", 0, j])
                elif v in (")", "]", "}"):
                    if frames:
                        frames.pop()
                elif v == "," and frames:
                    frames[-1][2] += 1
                elif v == "..." and "..." in self.vars:
                    refs.append(Ref(j, "...", j + 1, self.vars["..."], [tuple(f) for f in frames]))
            elif t.kind == NAME:
                prev = T[j - 1] if j > 0 else None
                is_field = prev is not None and prev.kind == OP and prev.value in (".", ":")
                if not is_field:
                    is_key = (
                        frames
                        and frames[-1][0] == "{"
                        and T[j + 1].is_op("=")
                        and prev is not None
                        and prev.kind == OP
                        and prev.value in ("{", ",", ";")
                    )
                    if not is_key:
                        path, end = _chain(T, j)
                        st = self.state_for(path)
                        if st is not None:
                            refs.append(Ref(j, path, end, st, [tuple(f) for f in frames]))
                            j = end
                            continue
                if t.value in FILTER_NAMES:
                    self.shared.has_filter = True
            elif t.kind == STR and t.names:
                for name in t.names:
                    st = self.vars.get(name)
                    if st is not None:
                        refs.append(Ref(j, name, j + 1, st, [tuple(f) for f in frames]))
            j += 1
        return refs

    # -- guards ---------------------------------------------------------------

    def classify_guard(self, ref: Ref, a: int, b: int, strict: bool = False) -> Set[str]:
        """What kind of check does this occurrence of the value amount to?

        `strict` is used outside `if` conditions (e.g. `local ok = type(x) == "number"`),
        where only explicit evidence counts and an arbitrary call is just a use.
        """
        T = self.T
        kinds: Set[str] = set()
        if ref.in_index() and not strict:
            kinds.add("allow")
        callee, _ = ref.call()
        if callee:
            last = re.split(r"[.:]", callee)[-1]
            if last in ("typeof", "type"):
                # find what the type is compared with: typeof(x) == "table"
                close = ref.end
                while close < b and not T[close].is_op(")"):
                    close += 1
                lit = T[close + 2] if close + 2 < len(T) and T[close + 1].kind == OP and T[close + 1].value in EQ_OPS else None
                if lit is not None and lit.kind == STR and lit.value == "table":
                    kinds.add("tabletype")
                    kinds.add("type")
                else:
                    kinds.add("type")
            elif last in COERCE:
                kinds.add("coerce")
            elif callee == "table.find":
                kinds.add("allow")
            elif last == "clamp":
                kinds.add("clamp")
            elif VALIDATOR_FN.search(last):
                kinds.add("call")
            elif last in LOOKUP_METHODS:
                if not strict:
                    kinds.add("allow")
            elif not strict:
                kinds.add("call")
            return kinds  # the call result is what gets compared, not the value itself

        nxt = T[ref.end]
        if nxt.is_op(":") and T[ref.end + 1].kind == NAME:
            method = T[ref.end + 1].value
            if method == "IsA":
                kinds.add("type")
            elif method in ("IsDescendantOf", "IsAncestorOf"):
                kinds.add("call")
            elif not strict:
                kinds.add("call")
            return kinds

        # operator on either side of the reference (skipping unary # and -)
        p = ref.k - 1
        while p >= a and T[p].kind == OP and T[p].value in ("#", "-", "("):
            p -= 1
        prev = T[p] if p >= a else None
        n = ref.end
        while n < b and T[n].is_op(")"):
            n += 1
        after = T[n] if n < b else None
        for side, other_idx in ((after, n + 1), (prev, p - 1)):
            if side is None or side.kind != OP:
                continue
            if side.value in REL_OPS:
                kinds.add("range")
            elif side.value in EQ_OPS:
                other = T[other_idx] if a <= other_idx < b else None
                if other is not None and other.is_kw("nil"):
                    kinds.add("weak")
                elif other is not None and other.kind == NAME and side is after \
                        and _chain(T, other_idx)[0] == ref.path:
                    kinds.add("nanproof")
                else:
                    kinds.add("enum")
        if not kinds and not strict:
            kinds.add("weak")
        return kinds

    def process_guard(self, a: int, b: int, kw: str, extra_kind: str = ""):
        T = self.T
        refs = self.scan(a, b)
        if self.player and not self.caller_gated:
            seg = T[a:b]
            if any(t.is_name(self.player) for t in seg) and any(
                t.kind == NAME and _GATE_WORD.search(t.value) for t in seg
            ):
                self.caller_gated = True
        if not refs and not self.picks:
            return
        has_not = any(t.is_kw("not") for t in T[a:b])
        has_floor = any((t.is_name("floor") or t.is_op("%")) for t in T[a:b])
        counts: Dict[str, int] = {}
        for r in refs:
            counts[r.path] = counts.get(r.path, 0) + 1
        for ref in refs:
            kinds = self.classify_guard(ref, a, b)
            if extra_kind:
                kinds.add(extra_kind)
            if has_floor and counts.get(ref.path, 0) >= 2:
                kinds.add("nanproof")
            st = ref.state
            for kind in kinds:
                self.mark(st, kind)
            if "range" in kinds and "nanproof" not in st.kinds:
                reject = False
                if kw in ("if", "elseif") and not has_not:
                    first = T[b + 1]
                    reject = (
                        first.is_kw("return") or first.is_kw("break")
                        or first.is_name("error") or first.is_name("continue")
                    )
                if reject:
                    if not st.reject_line:
                        st.reject_line = T[a].line
                else:
                    st.kinds.add("nanproof")
        if self.picks:
            names = {t.value for t in T[a:b] if t.kind == NAME}
            for name, pick in self.picks.items():
                if name not in names:
                    continue
                if (self.player and self.player in names) or len(names & set(self.picks)) > 1:
                    pick.authorized = True
                elif names & {"UserId", "Team", "TeamColor", "Owner", "owner", "IsFriendsWith", "GetRankInGroup"}:
                    pick.authorized = True

    # -- sinks ----------------------------------------------------------------

    def nan_risk(self, st: VarState) -> bool:
        return bool(st.reject_line) and "nanproof" not in st.kinds and not (st.kinds & {"allow", "enum", "clamp"})

    def compared_inline(self, ref: Ref) -> bool:
        """`x == true`, `x > 0`, `not x`: the expression's value is a boolean."""
        T = self.T
        after, before = T[ref.end], T[ref.k - 1]
        if after.kind == OP and (after.value in EQ_OPS or after.value in REL_OPS):
            return True
        if before.kind == OP and (before.value in EQ_OPS or before.value in REL_OPS):
            return True
        return before.is_kw("not")

    def follow(self, ref: Ref, callee: str, argidx: int) -> bool:
        """Continue the analysis inside a function defined in this project."""
        parts = re.split(r"[.:]", callee)
        fn = parts[-1]
        call_sep = ":" if ":" in callee else "."
        target: Optional[Unit] = None
        if len(parts) > 1 and parts[0] in self.unit.requires:
            for unit in self.shared.index.get(self.unit.requires[parts[0]], []):
                if fn in unit.funcs:
                    target = unit
                    break
        if target is None and fn in self.unit.funcs and (len(parts) == 1 or parts[0] not in self.unit.requires):
            target = self.unit
        if target is None:
            return False
        if self.depth >= self.MAX_DEPTH:
            return True
        T2 = target.lx.tokens
        func_idx = target.funcs[fn]
        params, body_start = _parse_params(T2, func_idx, len(T2))
        def_sep = "."
        j = func_idx + 1
        while T2[j].kind == NAME and T2[j + 1].kind == OP and T2[j + 1].value in (".", ":"):
            def_sep = T2[j + 1].value
            j += 2
        index = argidx
        if def_sep == ":" and call_sep == ".":
            index -= 1
        elif def_sep == "." and call_sep == ":":
            index += 1
        if index < 0 or index >= len(params):
            return True
        key = (target.script.path, func_idx, index, ref.state.origin)
        if key in self.shared.followed:
            return True
        self.shared.followed.add(key)
        where = f"`{callee}()` at {self.unit.script.path}:{self.T[ref.k].line}"
        child = FlowAnalyzer(
            target, self.shared, (body_start, target.lx.func_end[func_idx]), "",
            self.depth + 1, self.via + " then " + where if self.via else where,
        )
        child.vars[params[index].name] = ref.state  # shared: checks inside the callee count
        child.walk()
        return True

    def check_call_sinks(self, refs: List[Ref], a: int, b: int):
        T = self.T
        for ref in refs:
            st = ref.state
            line = T[ref.k].line
            name = ref.path
            if self.compared_inline(ref):
                self.mark(st, "enum")
                continue
            # method called on the tainted value itself
            if T[ref.end].is_op(":") and T[ref.end + 1].kind == NAME and T[ref.end + 2].is_op("("):
                method = T[ref.end + 1].value
                if method in MUTATING_METHODS:
                    self.used(st, line)
                    if not st.owned:
                        self.emit(
                            "AE013", Severity.HIGH, line,
                            f"`{name}:{method}()` runs on an Instance the client sent, and nothing checks "
                            f"that the caller owns or may affect it. A client can pass any Instance it can "
                            f"see, including another player's character or parts of the map.",
                            st.origin,
                        )
                continue

            callee, argidx = ref.call()
            if not callee:
                continue
            last = re.split(r"[.:]", callee)[-1]
            recv = callee[: -len(last) - 1] if len(callee) > len(last) else ""
            recv_root = re.split(r"[.:]", recv)[0] if recv else ""
            is_http = "http" in recv.lower() or self.aliases.get(recv_root) == "HttpService"

            if last in ("require", "loadstring") and not recv:
                self.used(st, line)
                if not (st.kinds & {"allow", "enum"}):
                    self.emit(
                        "AE001", Severity.CRITICAL, line,
                        f"Client-controlled `{name}` reaches `{last}()`. The client chooses what code the "
                        f"server loads.", st.origin,
                    )
            elif callee == "Instance.new":
                self.used(st, line)
                if not (st.kinds & {"allow", "enum"}):
                    self.emit(
                        "AE001", Severity.HIGH, line,
                        f"Client-controlled `{name}` is the class name passed to `Instance.new`. Restrict it "
                        f"to an allowlist of classes.", st.origin,
                    )
            elif last in DATASTORE_METHODS and not is_http:
                self.used(st, line)
                if argidx == 0:
                    arg_names = {t.value for t in T[max(a, ref.k - 8) : min(b, ref.end + 8)] if t.kind == NAME}
                    if not st.validated and self.player not in arg_names and "UserId" not in arg_names:
                        self.emit(
                            "AE017", Severity.HIGH, line,
                            f"The DataStore key passed to `{callee}` is built from client-controlled "
                            f"`{name}` with no validation. A client can read or overwrite records that are "
                            f"not theirs.", st.origin,
                        )
                elif last != "GetAsync" and not st.validated:
                    self.emit(
                        "AE001", Severity.HIGH, line,
                        f"Client-controlled `{name}` is saved by `{callee}` with no validation. Whatever "
                        f"the client sends becomes persistent data.", st.origin,
                    )
            elif is_http or last in OUTBOUND_METHODS:
                self.used(st, line)
                if st.owned:
                    continue  # checked against a pattern, allowlist, or validator
                self.emit(
                    "AE009", Severity.HIGH if not st.validated else Severity.MEDIUM, line,
                    f"Client-controlled `{name}` reaches `{callee}`. Do not let a client steer an outbound "
                    f"request, teleport, or cross-server message; allowlist the destination.", st.origin,
                )
            elif last in RELAY_METHODS:
                self.used(st, line)
                if not st.validated and not self.shared.has_filter:
                    self.emit(
                        "AE016", Severity.MEDIUM, line,
                        f"`{name}` is forwarded to other clients by `{callee}` exactly as the sender "
                        f"supplied it. Validate its shape, and pass any player-visible text through "
                        f"TextService filtering first.", st.origin,
                    )
            elif callee in SIZE_CALLEES or last == "rep":
                self.used(st, line)
                if not (st.kinds & BOUND_KINDS):
                    self.emit(
                        "AE015", Severity.MEDIUM, line,
                        f"Client-controlled `{name}` sets the size or duration of `{callee}` with no upper "
                        f"bound. One call can allocate or stall as much as the client asks for.", st.origin,
                    )
            elif last in LOOKUP_METHODS or last in READONLY_METHODS or last in COERCE or last in TRANSPARENT:
                continue
            elif last in _HARMLESS_CALLEES:
                continue
            elif self.follow(ref, callee, argidx):
                continue
            elif SENSITIVE_FN.search(last):
                econ = is_economy(callee)
                self.shared.passed_to.setdefault(st.origin, (callee, self.unit.script.path, line))
                if not st.validated:
                    engine = ":" in callee and last[:1].isupper()
                    tail = (
                        "" if engine else
                        f" (`{callee}` is not defined in the scanned files, so its own checks, if any, "
                        f"could not be seen.)"
                    )
                    self.emit(
                        "AE001", Severity.CRITICAL if econ else Severity.HIGH, line,
                        f"Client-controlled `{name}` is passed to `{callee}()` and nothing validates it "
                        f"first.{tail}", st.origin,
                    )
                elif econ and self.nan_risk(st):
                    self.emit(
                        "AE012", Severity.MEDIUM, line,
                        f"`{name}` passes the range check on line {st.reject_line} when it is NaN (every "
                        f"comparison with NaN is false, so a reject-style guard lets it through), then "
                        f"reaches `{callee}()`. Add `{name} ~= {name}` to the rejection, or check "
                        f"`math.floor({name}) == {name}`.", st.origin,
                        related=[(st.reject_line, "this guard does not reject NaN")],
                    )
            else:
                self.shared.passed_to.setdefault(st.origin, (callee, self.unit.script.path, line))

    def rhs_guards(self, refs: List[Ref], a: int, b: int) -> bool:
        """Checks written as expressions: `local ok = type(x) == "number"`.

        Returns True when every reference on the right-hand side is such a check,
        meaning the assigned value is a boolean, not client data.
        """
        all_guards = True
        for ref in refs:
            kinds = self.classify_guard(ref, a, b, strict=True)
            if kinds & (STRONG_KINDS | {"nanproof"}):
                for kind in kinds:
                    self.mark(ref.state, kind)
            else:
                all_guards = False
        return all_guards and bool(refs)

    def process_assignment(self, kind: str, a: int, b: int):
        T = self.T
        eq = _find_assign(T, a, b)
        if eq < 0:
            if kind == "expr":
                self.process_expr(a, b)
            return
        op = T[eq].value
        lhs_refs = self.scan(a, eq)
        rhs_refs = self.scan(eq + 1, b)

        targets: List[str] = []
        bare = True
        j = a
        while j < eq:
            t = T[j]
            if t.kind == NAME and (j == a or T[j - 1].is_op(",")):
                nxt = T[j + 1]
                if nxt.is_op(",") or j + 1 == eq or nxt.is_op(":"):
                    targets.append(t.value)
                    if nxt.is_op(":"):  # skip a type annotation
                        j += 1
                        depth = 0
                        while j < eq and not (depth == 0 and T[j].is_op(",")):
                            if T[j].kind == OP and T[j].value in ("(", "{", "<"):
                                depth += 1
                            elif T[j].kind == OP and T[j].value in (")", "}", ">"):
                                depth -= 1
                            j += 1
                        continue
                else:
                    bare = False
            elif not t.is_op(","):
                bare = False
            j += 1
        if kind == "local":
            bare = True

        if bare and targets and op == "=":
            if not rhs_refs:
                for tgt in targets:
                    self._forget(tgt)
                    self.picks.pop(tgt, None)
                self._track_pick_alias(targets, eq + 1, b)
                return
            if self.rhs_guards(rhs_refs, eq + 1, b):
                for tgt in targets:
                    self._forget(tgt)
                return
            # plain alias: `local _k = k` keeps pointing at the same value
            if len(rhs_refs) == 1 and rhs_refs[0].k == eq + 1 and rhs_refs[0].end == b and len(targets) == 1:
                self._forget(targets[0])
                self.vars[targets[0]] = rhs_refs[0].state
                return
            lookups = [
                r for r in rhs_refs
                if r.in_index() or re.split(r"[.:]", r.call()[0])[-1] in LOOKUP_METHODS
            ]
            if len(lookups) == len(rhs_refs):
                seg_names = {t.value for t in T[eq + 1 : b] if t.kind == NAME}
                root = T[eq + 1].value if T[eq + 1].kind == NAME else ""
                is_player = (
                    bool(seg_names & {"GetPlayerByUserId", "GetPlayerFromCharacter"})
                    or self.aliases.get(root) == "Players"
                    or root == "Players"
                )
                broad = root in ("workspace", "Workspace", "game")
                pick_kind = "player" if is_player else ("instance" if broad else "table")
                for tgt in targets:
                    self._forget(tgt)
                    self.picks[tgt] = Pick(pick_kind, rhs_refs[0].state.origin, T[a].line)
                if pick_kind == "table":
                    for r in rhs_refs:
                        self.mark(r.state, "allow")
                return
            direct = [
                r for r in rhs_refs
                if not r.call()[0]
                or (r.call()[0] != "Instance.new" and re.split(r"[.:]", r.call()[0])[-1] in PASS_THROUGH)
            ]
            if not direct:
                # every use is an argument to some other function: the result is
                # that function's, not the client's
                for tgt in targets:
                    self._forget(tgt)
                self.check_call_sinks(rhs_refs, eq + 1, b)
                return
            # A value built from several client values is validated only if every
            # one of them is; it then carries the checks they have in common plus
            # the fact that it is validated at all.
            new_kinds: Set[str] = set()
            reject_line = 0
            if all(r.state.validated for r in direct):
                common = set.intersection(*(set(r.state.kinds) for r in direct))
                new_kinds = common | ({"call"} if len(direct) > 1 else set())
                if not all("nanproof" in r.state.kinds for r in direct):
                    new_kinds.discard("nanproof")
            for r in direct:
                reject_line = reject_line or r.state.reject_line
            j = eq + 1
            while j < b and (T[j].kind == NAME or (T[j].kind == OP and T[j].value in (".", ":"))):
                j += 1
            first_callee = _callee_before(T, j) if j < b and T[j].is_op("(") else ""
            wrap = re.split(r"[.:]", first_callee)[-1] if first_callee else ""
            derived = VarState(direct[0].state.origin, new_kinds, reject_line, T[a].line)
            if wrap in COERCE:
                self.mark(derived, "coerce")
            elif wrap == "clamp":
                self.mark(derived, "clamp")
                derived.kinds.add("nanproof")
            for tgt in targets:
                self._forget(tgt)
                self.vars[tgt] = derived.copy()
            self.check_call_sinks(rhs_refs, eq + 1, b)
            return

        lhs_text = _text(T, a, eq)
        lhs_last = T[eq - 1].value if T[eq - 1].kind == NAME else ""

        for ref in lhs_refs:
            st = ref.state
            line = T[ref.k].line
            self.used(st, line)
            if ref.in_index():
                if not st.validated:
                    self.emit(
                        "AE017", Severity.MEDIUM, line,
                        f"Client-controlled `{ref.path}` is used as a table key in a write "
                        f"(`{lhs_text}`). A client can create unbounded entries or overwrite another "
                        f"player's slot. Check it against the keys you expect.", st.origin,
                    )
            elif lhs_last and lhs_last[:1].isupper() and ("." in ref.path or ref.end < eq) and not st.owned:
                self.emit(
                    "AE013", Severity.HIGH, line,
                    f"`{lhs_text}` writes a property on an Instance the client sent, with no check that "
                    f"the caller owns or may change it.", st.origin,
                )

        econ = is_economy(lhs_text)
        prop_write = lhs_last == "Value" or lhs_last[:1].isupper()
        compound = op != "="
        dataish = bool(re.search(r"(?i)(data|profile|save|stats|inventory|state|session)", lhs_text))
        self.rhs_guards(rhs_refs, eq + 1, b)
        for ref in rhs_refs:
            st = ref.state
            line = T[ref.k].line
            if ref.in_index():
                continue
            callee, _ = ref.call()
            if callee and re.split(r"[.:]", callee)[-1] not in PASS_THROUGH:
                continue  # passed through a function first; judged as a call argument
            if self.compared_inline(ref):
                continue
            self.used(st, line)
            if not st.validated:
                if econ or lhs_last == "Value":
                    sev = Severity.CRITICAL
                elif prop_write or dataish or compound:
                    sev = Severity.HIGH
                else:
                    continue
                self.emit(
                    "AE001", sev, line,
                    f"Client-controlled `{ref.path}` flows into `{lhs_text} {op} ...` and nothing "
                    f"validates it first. The client decides this value.", st.origin,
                )
            elif (econ or lhs_last == "Value" or compound) and self.nan_risk(st):
                self.emit(
                    "AE012", Severity.MEDIUM, line,
                    f"`{ref.path}` passes the range check on line {st.reject_line} when it is NaN (every "
                    f"comparison with NaN is false, so a reject-style guard lets it through), then is "
                    f"used in `{lhs_text} {op} ...`. Add `{ref.path} ~= {ref.path}` to the rejection, or "
                    f"check `math.floor({ref.path}) == {ref.path}`.", st.origin,
                    related=[(st.reject_line, "this guard does not reject NaN")],
                )
        self.check_call_sinks(rhs_refs, eq + 1, b)
        self.check_pick_use(a, b, lhs_write=True)

    def _track_pick_alias(self, targets: List[str], a: int, b: int):
        """`local hum = target.Character.Humanoid` keeps pointing at the pick."""
        T = self.T
        if a < b and T[a].kind == NAME and T[a].value in self.picks and len(targets) == 1:
            src = self.picks[T[a].value]
            if src.kind in ("player", "instance"):
                self.picks[targets[0]] = src

    def _forget(self, name: str):
        self.vars.pop(name, None)
        prefix = name + "."
        for key in [k for k in self.vars if k.startswith(prefix)]:
            del self.vars[key]

    def check_pick_use(self, a: int, b: int, lhs_write: bool = False):
        if not self.picks:
            return
        T = self.T
        for j in range(a, b):
            t = T[j]
            if t.kind != NAME or t.value not in self.picks:
                continue
            if j > a and T[j - 1].kind == OP and T[j - 1].value in (".", ":"):
                continue
            pick = self.picks[t.value]
            if pick.kind == "table" or pick.authorized or pick.reported or self.caller_gated:
                continue
            path, end = _chain(T, j)
            acted = False
            if T[end].is_op(":") and T[end + 1].kind == NAME and T[end + 1].value in MUTATING_METHODS:
                acted = True
            elif lhs_write and _find_assign(T, a, b) > j and path != t.value:
                acted = True
            else:
                k = j - 1
                while k >= a and not T[k].is_op("("):
                    if T[k].kind == OP and T[k].value in (")", "="):
                        break
                    k -= 1
                if k >= a and T[k].is_op("("):
                    callee = _callee_before(T, k)
                    if callee and SENSITIVE_FN.search(re.split(r"[.:]", callee)[-1]):
                        acted = True
            if acted:
                pick.reported = True
                what = "player" if pick.kind == "player" else "Instance"
                self.emit(
                    "AE014" if pick.kind == "player" else "AE013", Severity.MEDIUM, t.line,
                    f"`{t.value}` is a {what} chosen by client-controlled `{pick.origin}` (line {pick.line}), "
                    f"and the handler changes it without checking that the caller is allowed to affect "
                    f"that {what}.", pick.origin,
                    related=[(pick.line, f"`{t.value}` is selected by the client here")],
                )

    def process_expr(self, a: int, b: int):
        T = self.T
        first = T[a]
        if first.kind == NAME:
            callee_end = a
            while T[callee_end + 1].kind == OP and T[callee_end + 1].value in (".", ":") and T[callee_end + 2].kind == NAME:
                callee_end += 2
            callee_last = T[callee_end].value
            if T[callee_end + 1].is_op("(") and VALIDATOR_FN.search(callee_last):
                self.process_guard(a, b, "assert", extra_kind="assert" if callee_last == "assert" else "call")
                return
        refs = self.scan(a, b)
        self.check_call_sinks(refs, a, b)
        self.check_pick_use(a, b)

    def process_for(self, a: int, b: int):
        T = self.T
        eq = _find_assign(T, a, b)
        if eq >= 0:
            for ref in self.scan(eq + 1, b):
                st = ref.state
                callee, _ = ref.call()
                if callee:
                    continue
                self.used(st, T[ref.k].line)
                if not (st.kinds & BOUND_KINDS):
                    self.emit(
                        "AE015", Severity.MEDIUM, T[ref.k].line,
                        f"Client-controlled `{ref.path}` is a loop bound with no upper limit. One call can "
                        f"make the server iterate as many times as the client asks.", st.origin,
                    )
            return
        in_idx = next((j for j in range(a, b) if T[j].is_kw("in")), -1)
        if in_idx < 0:
            return
        refs = self.scan(in_idx + 1, b)
        if not refs:
            return
        src = refs[0].state
        for j in range(a, in_idx):
            if T[j].kind == NAME and (j == a or T[j - 1].is_op(",")):
                self._forget(T[j].value)
                self.vars[T[j].value] = VarState(
                    src.origin, {k for k in src.kinds if k in ("call", "assert")}, 0, T[j].line
                )

    # -- driver ----------------------------------------------------------------

    def walk(self):
        s, e = self.body
        for kind, a, b, kw in _segments(self.T, s, e, self.lx):
            if kind == "cond":
                self.process_guard(a, b, kw)
            elif kind in ("local", "expr"):
                self.process_assignment(kind, a, b)
            elif kind == "for":
                self.process_for(a, b)
            elif kind == "return":
                refs = self.scan(a, b)
                self.rhs_guards(refs, a, b)
                self.check_call_sinks(refs, a, b)


_HARMLESS_CALLEES = frozenset(
    ("typeof", "type", "assert", "print", "warn", "error", "pairs", "ipairs", "next", "select", "pcall",
     "xpcall", "insert", "concat", "format", "clamp", "new", "fromRGB", "fromHSV", "rawget", "rawequal",
     "getmetatable", "tostring", "tonumber", "unpack", "spawn", "defer", "delay", "JSONEncode", "isnan")
)


def analyze_handler(unit: Unit, handler: Handler, index: Dict[str, List[Unit]]) -> List[Finding]:
    shared = Shared(handler, index)
    flow = FlowAnalyzer(unit, shared, handler.body, handler.player)
    for p in handler.params:
        if p.name != handler.player:
            flow.vars[p.name] = VarState(p.name, line=handler.line)
            shared.validated[p.name] = False
    flow.walk()

    for p in handler.params:
        if p.name == handler.player:
            p.status = "player"
        elif p.name in shared.flagged:
            p.status = "flagged"
        elif shared.validated.get(p.name):
            p.status = "validated"
        elif p.name in shared.direct_use:
            p.status = "unvalidated"
            path, line = shared.direct_use[p.name]
            note = ""
            if p.annotation:
                note = (
                    f" The `: {p.annotation}` annotation is a hint for the type checker; nothing enforces "
                    f"it at runtime, so the client can still send any value."
                )
            shared.findings.append(Finding(
                "AE002", Severity.LOW, path, line,
                f"Remote argument `{p.name}` is used but never validated: no type, range, or allowlist "
                f"check anywhere on its path.{note}",
                unit.lines[line - 1].strip()[:200] if path == unit.script.path and line <= len(unit.lines) else "",
                param=p.name, handler=handler.label,
            ))
        elif p.name in shared.passed_to:
            p.status = "unvalidated"
            callee, path, line = shared.passed_to[p.name]
            shared.findings.append(Finding(
                "AE002", Severity.INFO, path, line,
                f"Remote argument `{p.name}` is handed to `{callee}()` without being validated here, and "
                f"`{callee}` is outside the scanned files. Confirm that it validates the value.",
                unit.lines[line - 1].strip()[:200] if path == unit.script.path and line <= len(unit.lines) else "",
                param=p.name, handler=handler.label,
            ))
        else:
            p.status = "unused"
    return shared.findings


# --------------------------------------------------------------------------- #
# Handler discovery
# --------------------------------------------------------------------------- #

def _parse_params(T: List[Token], func_idx: int, limit: int) -> Tuple[List[ParamInfo], int]:
    k = func_idx + 1
    while k < limit and not T[k].is_op("("):
        k += 1
    params: List[ParamInfo] = []
    depth = 0
    j = k
    expect = True
    while j < limit:
        t = T[j]
        if t.kind == OP:
            if t.value in ("(", "{", "[", "<"):
                depth += 1
            elif t.value in (")", "}", "]", ">"):
                depth -= 1
                if depth == 0 and t.value == ")":
                    return params, j + 1
            elif t.value == "," and depth == 1:
                expect = True
            elif t.value == "..." and depth == 1 and expect:
                params.append(ParamInfo("..."))
                expect = False
            elif t.value == ":" and depth == 1 and params:
                a = j + 1
                d = 0
                while j + 1 < limit:
                    n = T[j + 1]
                    if n.kind == OP and n.value in ("(", "{", "[", "<"):
                        d += 1
                    elif n.kind == OP and n.value in (")", "}", "]", ">"):
                        if d == 0:
                            break
                        d -= 1
                    elif n.is_op(",") and d == 0:
                        break
                    j += 1
                params[-1].annotation = "".join(x.value for x in T[a : j + 1])[:40]
        elif t.kind == NAME and depth == 1 and expect:
            params.append(ParamInfo(t.value))
            expect = False
        j += 1
    return params, limit


def _function_table(T: List[Token], lx: Lexed) -> Dict[str, int]:
    table: Dict[str, int] = {}
    for i in lx.func_end:
        nxt = T[i + 1]
        if nxt.kind == NAME:  # function Name(...) / function A.b:c(...)
            j = i + 1
            last = nxt.value
            while T[j + 1].kind == OP and T[j + 1].value in (".", ":") and T[j + 2].kind == NAME:
                j += 2
                last = T[j].value
            table.setdefault(last, i)
        elif i >= 2 and T[i - 1].is_op("=") and T[i - 2].kind == NAME:
            table.setdefault(T[i - 2].value, i)
    return table


def _receiver_text(T: List[Token], dot_idx: int) -> Tuple[str, str]:
    """Walk back from the `.` before OnServerEvent to recover the remote expression."""
    j = dot_idx - 1
    start = dot_idx
    while j >= 0:
        t = T[j]
        if t.kind == OP and t.value in (")", "]"):
            depth = 1
            j -= 1
            while j >= 0 and depth:
                if T[j].kind == OP and T[j].value in (")", "]"):
                    depth += 1
                elif T[j].kind == OP and T[j].value in ("(", "["):
                    depth -= 1
                j -= 1
            start = j + 1
            continue
        if t.kind == NAME:
            start = j
            if j > 0 and T[j - 1].kind == OP and T[j - 1].value in (".", ":"):
                j -= 2
                continue
        break
    expr = _text(T, start, dot_idx, 30)
    label = ""
    for t in reversed(T[start:dot_idx]):
        if t.kind in (STR, NAME):
            label = t.value
            break
    return expr, label or "remote"


def find_handlers(unit: Unit) -> List[Handler]:
    script, lx = unit.script, unit.lx
    T = lx.tokens
    funcs = unit.funcs
    handlers: List[Handler] = []
    n = len(T)
    for i, t in enumerate(T):
        if t.kind != NAME:
            continue
        func_idx = -1
        kind = ""
        if t.value == "OnServerEvent" and i >= 1 and T[i - 1].is_op(".") and T[i + 1].is_op(":"):
            if T[i + 2].kind == NAME and T[i + 2].value in ("Connect", "Once", "ConnectParallel") and T[i + 3].is_op("("):
                target = T[i + 4]
                kind = "event"
                if target.is_kw("function"):
                    func_idx = i + 4
                elif target.kind == NAME:
                    func_idx = funcs.get(_chain(T, i + 4)[0].split(".")[-1], -1)
        elif t.value == "OnServerInvoke" and i >= 1 and T[i - 1].is_op(".") and T[i + 1].is_op("="):
            target = T[i + 2]
            kind = "invoke"
            if target.is_kw("function"):
                func_idx = i + 2
            elif target.kind == NAME:
                funcs = funcs if funcs is not None else _function_table(T, lx)
                func_idx = funcs.get(_chain(T, i + 2)[0].split(".")[-1], -1)
        elif (
            t.value == "Client" and i >= 3 and T[i - 1].is_op(".") and T[i - 2].kind == NAME
            and T[i - 3].is_kw("function") and T[i + 1].is_op(":") and T[i + 2].kind == NAME and T[i + 3].is_op("(")
        ):
            kind = "knit"
            func_idx = i - 3
        if func_idx < 0 or func_idx not in lx.func_end:
            continue
        params, body_start = _parse_params(T, func_idx, n)
        if kind == "knit":
            expr, label = f"{T[i - 2].value}.Client:{T[i + 2].value}", T[i + 2].value
        else:
            expr, label = _receiver_text(T, i - 1)
            if expr == label and label in unit.local_names:
                label = unit.local_names[label]  # `local remote = Remotes.GiveCash`
        player = params[0].name if params and params[0].name != "..." else ""
        handlers.append(
            Handler(
                kind=kind, label=label, remote_expr=expr, path=script.path, line=t.line,
                func_idx=func_idx, params=params, body=(body_start, lx.func_end[func_idx]), player=player,
            )
        )
    return handlers


# --------------------------------------------------------------------------- #
# Whole-file rules
# --------------------------------------------------------------------------- #

_WEBHOOK = re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}")
_TOKENISH = re.compile(r"^(?:Bearer\s+\S{16,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abp]-[\w-]{16,})")
_SECRET_NAME = re.compile(r"(?i)(api_?key|secret|password|passwd|auth_?token|access_?token|webhook|private_?key)")
_HIGH_ENTROPY = re.compile(r"^[A-Za-z0-9+/=_\-.]{20,}$")
_ESCAPES = re.compile(r"\\(?:\d{1,3}|x[0-9a-fA-F]{2})")


def _service_aliases(T: List[Token]) -> Dict[str, str]:
    aliases: Dict[str, str] = {}
    for i, t in enumerate(T):
        if t.is_name("GetService") and T[i + 1].is_op("(") and T[i + 2].kind == STR:
            j = i - 1
            while j >= 0 and j > i - 8 and not T[j].is_op("="):
                j -= 1
            if j >= 1 and T[j].is_op("=") and T[j - 1].kind == NAME:
                aliases[T[j - 1].value] = T[i + 2].value
    return aliases


def file_rules(script: Script, lx: Lexed, lines: List[str], aliases: Dict[str, str]) -> List[Finding]:
    T = lx.tokens
    out: List[Finding] = []
    ctx = script.context
    serverish = ctx in (SERVER, MODULE)

    def snip(line: int) -> str:
        return lines[line - 1].strip()[:200] if 1 <= line <= len(lines) else ""

    def add(rule, sev, line, msg, redact=False):
        out.append(Finding(rule, sev, script.path, line, msg, "(redacted)" if redact else snip(line)))

    string_char_run = 0
    for i, t in enumerate(T):
        if t.kind == NAME:
            v = t.value
            prev = T[i - 1] if i else None
            is_field = prev is not None and prev.kind == OP and prev.value in (".", ":")
            nxt = T[i + 1]
            if v == "loadstring" and not is_field and nxt.is_op("("):
                add("AE004", Severity.CRITICAL if serverish else Severity.HIGH, t.line,
                    "`loadstring` runs a string as code. If any part of that string can come from a remote, "
                    "a DataStore, HTTP, or an asset you do not control, this is remote code execution.")
            elif v == "require" and not is_field and nxt.is_op("("):
                arg = T[i + 2]
                if arg.kind == NUM and T[i + 3].is_op(")"):
                    add("AE005", Severity.HIGH, t.line,
                        f"`require({arg.value})` downloads and runs a module by asset ID. Whoever owns that "
                        "asset can change what it returns at any time; your place file never changes.")
                elif arg.is_name("tonumber") or (arg.kind == NAME and arg.value in ("string", "table") and T[i + 3].is_op(".")):
                    add("AE018", Severity.CRITICAL, t.line,
                        "`require` is called with a computed value (number parsing or string building). "
                        "Legitimate code requires a ModuleScript Instance; computing the target is how "
                        "backdoors hide the asset ID they load.")
            elif v in ("getfenv", "setfenv") and not is_field and nxt.is_op("("):
                add("AE018", Severity.MEDIUM, t.line,
                    f"`{v}` reaches into a function's global environment. It is rare in honest game code "
                    "and common in backdoors, which use it to call `require` without naming it.")
            elif v == "LocalPlayer" and is_field and prev.value == "." and ctx == SERVER:
                add("AE006", Severity.MEDIUM, t.line,
                    "`LocalPlayer` is nil on the server. This script is either running in the wrong place or "
                    "was written assuming a single trusted client.")
            elif v == "FilteringEnabled" and nxt.is_op("=") and T[i + 2].is_kw("false"):
                add("AE007", Severity.CRITICAL, t.line,
                    "`FilteringEnabled = false` attempts to disable replication filtering, the boundary the "
                    "whole security model rests on.")
            elif v == "InvokeClient" and is_field and nxt.is_op("(") and serverish:
                add("AE021", Severity.MEDIUM, t.line,
                    "`InvokeClient` makes the server wait for a client. The client can never return, or "
                    "can error, and the calling thread is stuck or dead. Send with FireClient and have the "
                    "client answer through a validated RemoteEvent.")
            elif v == "SetNetworkOwner" and is_field and nxt.is_op("(") and serverish:
                arg = T[i + 2]
                if not arg.is_kw("nil") and not arg.is_op(")"):
                    add("AE011", Severity.LOW, t.line,
                        "`SetNetworkOwner` gives a client physics authority over this part. From then on the "
                        "server reads the position that client reports. Fine for a vehicle the player drives; "
                        "not for anything whose position decides an outcome.")
            elif v == "LoadAsset" and is_field and nxt.is_op("(") and serverish:
                add("AE019", Severity.MEDIUM, t.line,
                    "`InsertService:LoadAsset` pulls an asset into the running game. If the ID is not a "
                    "constant you own, this loads someone else's scripts.")
            elif v == "GetObjects" and is_field and nxt.is_op("("):
                add("AE019", Severity.HIGH, t.line,
                    "`GetObjects` loads assets by URL at runtime, a common backdoor delivery path.")
            elif v == "Name" and is_field and prev.value == "." and serverish and nxt.kind == OP \
                    and nxt.value in EQ_OPS and T[i + 2].kind == STR:
                base = T[i - 2]
                if base.kind == NAME and re.search(r"(?i)(player|plr|user|owner|admin|sender|caller)", base.value):
                    add("AE010", Severity.MEDIUM, t.line,
                        f"This permission check compares a username (`{T[i + 2].value[:30]}`). Usernames can "
                        "be changed and later claimed by someone else. Compare `UserId` instead.")
            elif v == "char" and is_field and i >= 2 and T[i - 2].is_name("string") and nxt.is_op("("):
                j = i + 2
                nums = 0
                while T[j].kind == NUM and T[j + 1].kind == OP and T[j + 1].value in (",", ")"):
                    nums += 1
                    if T[j + 1].value == ")":
                        break
                    j += 2
                if nums >= 6:
                    add("AE018", Severity.MEDIUM, t.line,
                        f"`string.char` builds a {nums}-character string from byte values. Code that hides "
                        "its strings this way is usually hiding what it requires or calls.")
            elif v == "Value" and is_field and ctx == CLIENT and nxt.kind == OP and nxt.value in ASSIGN_OPS:
                j = i - 1
                chain = []
                while j >= 1 and T[j].is_op(".") and T[j - 1].kind == NAME:
                    chain.append(T[j - 1].value)
                    j -= 2
                text = ".".join(reversed(chain))
                if "leaderstats" in text:
                    add("AE003", Severity.MEDIUM, t.line,
                        f"A client script writes `{text}.Value`. With filtering on this changes only that "
                        "player's own screen, so the displayed balance and the real one disagree. If the "
                        "server ever reads this value back from the client, it is an exploit.")
        elif t.kind == STR:
            v = t.value
            if len(v) < 16 or len(v) > 400:
                if len(v) >= 40:
                    esc = len(_ESCAPES.findall(v[:2000]))
                    if esc >= 24 and esc * 3 >= min(len(v), 2000) // 2:
                        add("AE018", Severity.MEDIUM, t.line,
                            "This string is written almost entirely as numeric escapes. Honest code has no "
                            "reason to encode readable text this way.")
                continue
            sev_secret = Severity.CRITICAL if ctx != SERVER else Severity.HIGH
            where = (
                "This script replicates to every player, so anyone can read it."
                if ctx != SERVER else
                "Keep credentials in Secrets Store rather than in source, and rotate this one."
            )
            if _WEBHOOK.search(v):
                add("AE008", sev_secret, t.line, f"A Discord webhook URL is hard-coded. {where}", redact=True)
            elif _TOKENISH.match(v):
                add("AE008", sev_secret, t.line, f"An API token is hard-coded. {where}", redact=True)
            elif _HIGH_ENTROPY.match(v) and i >= 2 and T[i - 1].is_op("=") and T[i - 2].kind == NAME \
                    and _SECRET_NAME.search(T[i - 2].value) and re.search(r"\d", v) and re.search(r"[A-Za-z]", v):
                add("AE008", sev_secret, t.line,
                    f"`{T[i - 2].value}` is assigned what looks like a credential. {where}", redact=True)
    return out


def race_rule(script: Script, lx: Lexed, lines: List[str]) -> List[Finding]:
    """AE020: a value is checked, the thread yields, then the value is changed."""
    T = lx.tokens
    out: List[Finding] = []
    seen: Set[int] = set()
    for func_idx, end_idx in lx.func_end.items():
        body_start = _skip_params(T, func_idx, end_idx)
        checks: Dict[str, int] = {}
        yields: List[Tuple[int, str]] = []
        for kind, a, b, kw in _segments(T, body_start, end_idx, lx):
            if kind == "cond":
                for j in range(a, b):
                    t = T[j]
                    if t.kind == NAME and not (j > a and T[j - 1].kind == OP and T[j - 1].value in (".", ":")):
                        path, end = _chain(T, j)
                        if "." not in path:
                            continue
                        before = T[j - 1] if j > a else None
                        after = T[end] if end < b else None
                        if (after is not None and after.kind == OP and after.value in REL_OPS) or (
                            before is not None and before.kind == OP and before.value in REL_OPS
                        ):
                            checks.setdefault(path, j)
            else:
                for j in range(a, b):
                    t = T[j]
                    if t.kind == NAME and T[j + 1].is_op("(") and (t.value in YIELD_NAMES or t.value.endswith("Async")):
                        yields.append((j, t.value))
                if kind == "expr" and checks:
                    eq = _find_assign(T, a, b)
                    if eq < 0 or T[a].kind != NAME:
                        continue
                    path, end = _chain(T, a)
                    if end != eq or path not in checks:
                        continue
                    op = T[eq].value
                    rhs = {x.value for x in T[eq + 1 : b]}
                    if op in ("-=", "+=") or (op == "=" and path.split(".")[0] in rhs and rhs & {"-", "+"}):
                        check_idx = checks[path]
                        between = [(j, name) for j, name in yields if check_idx < j < a]
                        if between and T[a].line not in seen:
                            seen.add(T[a].line)
                            yj, yname = between[0]
                            out.append(Finding(
                                "AE020", Severity.MEDIUM, script.path, T[a].line,
                                f"`{path}` is checked on line {T[check_idx].line}, the thread yields at "
                                f"`{yname}` on line {T[yj].line}, and only then is `{path}` changed. A second "
                                f"call can run during the yield and pass the same check against the old "
                                f"value. Change `{path}` before yielding, or re-check it afterwards.",
                                lines[T[a].line - 1].strip()[:200] if T[a].line <= len(lines) else "",
                                related=[
                                    (T[check_idx].line, lines[T[check_idx].line - 1].strip()[:90] + "   <-- checked here"),
                                    (T[yj].line, lines[T[yj].line - 1].strip()[:90] + "   <-- yields here"),
                                ],
                            ))
    return out


# --------------------------------------------------------------------------- #
# Suggested fix
# --------------------------------------------------------------------------- #

_STRING_METHODS = frozenset(("sub", "len", "lower", "upper", "match", "gmatch", "find", "split", "gsub", "format"))


def _infer_types(T: List[Token], h: Handler) -> None:
    names = {p.name: p for p in h.params if p.name not in (h.player, "...")}
    votes: Dict[str, Dict[str, int]] = {n: {} for n in names}
    s, e = h.body
    for j in range(s, e):
        t = T[j]
        if t.kind != NAME or t.value not in names:
            continue
        if j > s and T[j - 1].kind == OP and T[j - 1].value in (".", ":"):
            continue
        prev, nxt = T[j - 1], T[j + 1]
        guess = ""
        if (nxt.kind == OP and nxt.value in ARITH_OPS | REL_OPS) or (prev.kind == OP and prev.value in ARITH_OPS | REL_OPS):
            guess = "number"
        elif nxt.is_op("..") or prev.is_op("..") or prev.is_op("["):
            guess = "string"
        elif nxt.is_op(":") and T[j + 2].kind == NAME:
            guess = "string" if T[j + 2].value in _STRING_METHODS else "Instance"
        elif nxt.is_op(".") and T[j + 2].kind == NAME:
            guess = "Instance" if T[j + 2].value[:1].isupper() else "table"
        elif prev.is_op("#") or (prev.is_op("(") and T[j - 2].kind == NAME and T[j - 2].value in ("pairs", "ipairs")):
            guess = "table"
        elif prev.is_op("(") and T[j - 2].is_name("tonumber"):
            guess = "number"
        if guess:
            votes[t.value][guess] = votes[t.value].get(guess, 0) + 1
    for name, p in names.items():
        ann = p.annotation.strip().rstrip("?")
        if ann in ("number", "string", "boolean"):
            p.inferred = ann
        elif ann in ("Vector3", "CFrame", "Color3", "Vector2", "UDim2"):
            p.inferred = ann
        elif ann and ann[:1].isupper():
            p.inferred = "Instance:" + ann
        elif ann.startswith("{"):
            p.inferred = "table"
        elif votes[name]:
            p.inferred = max(votes[name].items(), key=lambda kv: kv[1])[0]
        elif re.search(r"(?i)(amount|count|qty|quantity|price|cost|level|damage|dmg|index|num|size|total)$", name):
            p.inferred = "number"
        elif re.search(r"(?i)(name|text|message|msg|id|key|kind|type|slot|code|path|label)$", name):
            p.inferred = "string"


def suggest_fix(T: List[Token], h: Handler) -> str:
    if h.kind == "knit":
        return ""
    _infer_types(T, h)
    rows = []
    for p in h.params:
        if p.name == h.player:
            continue
        if p.name == "...":
            rows.append("        -- TODO: this handler takes `...`; give each argument an explicit check")
            continue
        kind = p.inferred
        if kind == "number":
            check = "V.number({ min = 0, max = 1000 })"
            hint = "set the real range; add integer = true for counts"
        elif kind == "string":
            check = "V.string({ maxLen = 64 })"
            hint = "prefer V.enum({...}) if there is a fixed set of values"
        elif kind == "boolean":
            check, hint = "V.boolean()", ""
        elif kind.startswith("Instance"):
            cls = kind.split(":", 1)[1] if ":" in kind else "Instance"
            check = f'V.instanceOf("{cls}")'
            hint = "then check in onFire that the caller owns it"
        elif kind == "table":
            check = "V.shape({ --[[ field = check ]] })"
            hint = "list every field you read"
        elif kind in ("Vector3", "CFrame", "Color3", "Vector2", "UDim2"):
            check, hint = f'V.datatype("{kind}")', "then bound it against server state"
        else:
            check = "--[[ TODO: check for this argument ]]"
            hint = "type could not be inferred"
        rows.append(f"        {check}, -- {p.name}" + (f": {hint}" if hint else ""))
    args = ", ".join(p.name for p in h.params)
    if h.kind == "invoke":
        head, fn = "aegis:guardFunction", "onInvoke"
    else:
        head, fn = "aegis:guardEvent", "onFire"
    return (
        f"{head}({h.remote_expr}, {{\n"
        f"    rate = {{ ratePerSecond = 5, burst = 10 }},\n"
        f"    schema = {{\n" + "\n".join(rows) + "\n    },\n"
        f"    {fn} = function({args})\n"
        f"        -- existing handler body; arguments now have the shapes above\n"
        f"    end,\n"
        f"}})"
    )


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

_INTERESTING = (
    "OnServerEvent", "OnServerInvoke", ".Client:", "loadstring", "require", "getfenv", "setfenv",
    "LocalPlayer", "FilteringEnabled", "InvokeClient", "SetNetworkOwner", "LoadAsset", "GetObjects",
    "string.char",
)
_LARGE = 256 * 1024
_IGNORE = re.compile(r"audit-ignore(?:-file)?\b([^\n]*)")


def _suppressions(lx: Lexed) -> Tuple[Dict[int, Set[str]], Optional[Set[str]]]:
    per_line: Dict[int, Set[str]] = {}
    whole: Optional[Set[str]] = None
    for line, text in lx.comments:
        m = _IGNORE.search(text)
        if not m:
            continue
        ids = set(re.findall(r"AE\d{3}", m.group(1)))
        if "audit-ignore-file" in text:
            whole = (whole or set()) | (ids or {"*"})
        else:
            per_line.setdefault(line, set()).update(ids or {"*"})
    return per_line, whole


def module_name(path: str) -> str:
    parts = [p for p in path.replace("\\", "/").split("/") if p]
    if not parts:
        return ""
    base = parts[-1]
    for ext in (".luau", ".lua"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    for mid in (".server", ".client"):
        if base.endswith(mid):
            base = base[: -len(mid)]
    if base == "init" and len(parts) > 1:
        base = parts[-2]
    return base


def _local_tables(T: List[Token]) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Map `local X = require(...)` and `local X = a.b.c` to what they name."""
    requires: Dict[str, str] = {}
    names: Dict[str, str] = {}
    for i, t in enumerate(T):
        if not (t.is_kw("local") and T[i + 1].kind == NAME and T[i + 2].is_op("=")):
            continue
        name = T[i + 1].value
        j = i + 3
        line = T[j].line
        last = ""
        depth = 0
        is_require = T[j].is_name("require") and T[j + 1].is_op("(")
        while T[j].kind != EOF and (T[j].line == line or depth > 0) and j < i + 60:
            tok = T[j]
            if tok.kind == OP and tok.value in ("(", "[", "{"):
                depth += 1
            elif tok.kind == OP and tok.value in (")", "]", "}"):
                depth -= 1
            elif tok.kind == KW:
                break
            elif tok.kind == NAME and tok.value not in ("require", "WaitForChild", "FindFirstChild", "GetService"):
                last = tok.value
            elif tok.kind == STR and len(tok.value) < 80:
                last = tok.value.replace("\\", "/").split("/")[-1]
            j += 1
        if last:
            (requires if is_require else names)[name] = last
    return requires, names


def build_unit(script: Script) -> Optional[Unit]:
    src = script.source
    if len(src) > _LARGE and not any(k in src for k in _INTERESTING):
        return None  # a data blob with nothing a rule could match
    lx = tokenize(src)
    limit = 4 * 1024 * 1024
    lines = (src if len(src) <= limit else src[:limit]).split("\n")
    requires, names = _local_tables(lx.tokens)
    return Unit(
        script=script, lx=lx, lines=lines, aliases=_service_aliases(lx.tokens),
        funcs=_function_table(lx.tokens, lx), requires=requires, local_names=names,
        module=module_name(script.path),
    )


def analyze_project(scripts: List[Script], with_suggestions: bool = True) -> FileResult:
    """Analyze every script, following calls between them."""
    units: List[Unit] = []
    index: Dict[str, List[Unit]] = {}
    for script in scripts:
        unit = build_unit(script)
        if unit is None:
            continue
        units.append(unit)
        index.setdefault(unit.module, []).append(unit)

    result = FileResult()
    suppress: Dict[str, Tuple[Dict[int, Set[str]], Optional[Set[str]]]] = {}
    for unit in units:
        script, lx, T = unit.script, unit.lx, unit.lx.tokens
        suppress[script.path] = _suppressions(lx)
        result.findings += file_rules(script, lx, unit.lines, unit.aliases)
        if script.context == CLIENT:
            continue
        if any(t.kind == NAME and (t.value in YIELD_NAMES or t.value.endswith("Async")) for t in T):
            result.findings += race_rule(script, lx, unit.lines)
        for h in find_handlers(unit):
            got = analyze_handler(unit, h, index)
            if got and with_suggestions:
                fix = suggest_fix(T, h)
                for f in got:
                    if f.rule in ("AE001", "AE002", "AE012", "AE015", "AE016", "AE017"):
                        f.suggestion = fix
            result.findings += got
            result.handlers.append(h)

    kept = []
    for f in result.findings:
        per_line, whole = suppress.get(f.path, ({}, None))
        if whole and ("*" in whole or f.rule in whole):
            continue
        ids = per_line.get(f.line, set()) | per_line.get(f.line - 1, set())
        if "*" in ids or f.rule in ids:
            continue
        kept.append(f)
    result.findings = kept
    return result
