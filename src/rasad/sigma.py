"""A Sigma rule engine: compiles a rule's detection into a function of one event.

Supported: field matching with the contains, startswith, endswith, all, re (with i, m, s),
windash, cidr, base64, base64offset, wide/utf16le/utf16be/utf16, exists, cased, fieldref,
lt/lte/gt/gte modifiers; wildcards * and ? with backslash escapes; keyword lists; null values;
conditions with and, or, not, parentheses, "1 of", "all of" and "them".

Not supported, and so refused at compile time: aggregations ("| count()"), correlations,
"expand" placeholders and any modifier not listed. Refused rules are counted, never guessed.
Values match without regard to case unless the "cased" or "re" modifier says otherwise, as the
Sigma specification asks.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

Event = dict[str, Any]
Test = Callable[[Event], bool]

KNOWN = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "windash", "cidr",
         "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "exists", "cased",
         "fieldref", "lt", "lte", "gt", "gte"}  # fmt: skip
DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")


class Unsupported(ValueError):
    """The rule uses something this engine does not do."""


@dataclass
class Rule:
    id: str
    title: str
    level: str
    status: str
    tags: list[str]
    logsource: dict[str, str]
    match: Test = field(repr=False)

    @property
    def techniques(self) -> set[str]:
        """ATT&CK technique ids from the tags, with and without the sub-technique."""
        out = set()
        for t in self.tags:
            m = re.fullmatch(r"attack\.(t\d{4})(?:\.(\d{3}))?", t.lower())
            if m:
                out.add(m.group(1).upper())
                if m.group(2):
                    out.add(f"{m.group(1).upper()}.{m.group(2)}")
        return out


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _parts(value: str) -> list[str]:
    """Split a Sigma value into literal characters and the wildcards "*" and "?" (as "\0*", "\0?").

    A backslash escapes only *, ? and another backslash; anywhere else it is a plain backslash,
    which is why 'C:\\Users\\' with startswith still ends in a literal backslash.
    """
    out, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(value[i + 1])
            i += 2
            continue
        out.append("\0" + c if c in "*?" else c)
        i += 1
    return out


def _matcher(parts: list[str]) -> Callable[[str], bool]:
    """The fastest test for a list of parts: equality, containment, prefix, suffix or a glob."""
    wild = [k for k, p in enumerate(parts) if p.startswith("\0")]
    text = "".join(p for p in parts if not p.startswith("\0"))
    n = len(parts)
    if not wild:
        return lambda s: s == text
    if all(parts[k] == "\0*" for k in wild):
        if wild == [0, n - 1] and n > 1:
            return lambda s: text in s
        if wild == [n - 1]:
            return lambda s: s.startswith(text)
        if wild == [0]:
            return lambda s: s.endswith(text)
    glob = "".join(
        p[1] if p.startswith("\0") else ("[" + p + "]" if p in "[]*?" else p) for p in parts
    )
    return lambda s: fnmatchcase(s, glob)


def _encodings(value: str, mods: list[str]) -> list[str]:
    """Apply windash and the byte encodings; one value may become several."""
    values = [value]
    if "windash" in mods:
        values = [d + v[1:] if v.startswith("-") else v for v in values for d in DASHES]
        values = list(
            dict.fromkeys(values + [v.replace(" -", " " + d) for v in values for d in DASHES])
        )
    enc = next((m for m in ("wide", "utf16le", "utf16be", "utf16") if m in mods), None)
    if "base64" in mods or "base64offset" in mods:
        codec = {
            "wide": "utf-16-le",
            "utf16le": "utf-16-le",
            "utf16be": "utf-16-be",
            "utf16": "utf-16",
        }.get(enc or "", "utf-8")
        out = []
        for v in values:
            raw = v.encode(codec)
            if "base64offset" in mods:
                # The three ways a string can sit inside a longer base64 text, as pySigma does it.
                for i in range(3):
                    encoded = base64.b64encode(b" " * i + raw).decode()
                    out.append(encoded[(0, 2, 3)[i] : (None, -3, -2)[(len(raw) + i) % 3]])
            else:
                out.append(base64.b64encode(raw).decode())
        return out
    if enc:
        raise Unsupported("an encoding modifier without base64")
    return values


def _value_test(name: str, mods: list[str], value: Any) -> Callable[[Any], bool]:
    """A test of one field value against one rule value."""
    if value is None:
        return lambda v: v is None or v == ""
    cased = "cased" in mods
    if "re" in mods:
        flags = (
            (re.IGNORECASE if "i" in mods else 0)
            | (re.MULTILINE if "m" in mods else 0)
            | (re.DOTALL if "s" in mods else 0)
        )
        try:
            rx = re.compile(_text(value), flags)
        except re.error as exc:
            raise Unsupported(f"bad regular expression in {name}: {exc}") from None
        return lambda v: v is not None and rx.search(_text(v)) is not None
    if "cidr" in mods:
        net = ipaddress.ip_network(_text(value), strict=False)

        def in_net(v: Any) -> bool:
            try:
                return v is not None and ipaddress.ip_address(_text(v).strip("[]")) in net
            except ValueError:
                return False

        return in_net
    if any(m in mods for m in ("lt", "lte", "gt", "gte")):
        limit = float(value)
        op = next(m for m in ("lt", "lte", "gt", "gte") if m in mods)

        def compare(v: Any) -> bool:
            try:
                x = float(v)
            except (TypeError, ValueError):
                return False
            return {"lt": x < limit, "lte": x <= limit, "gt": x > limit, "gte": x >= limit}[op]

        return compare
    tests = []
    for raw in _encodings(_text(value), mods):
        parts = _parts(raw if cased else raw.lower())
        if "contains" in mods or "base64offset" in mods:
            parts = ["\0*", *parts, "\0*"]
        elif "startswith" in mods:
            parts = [*parts, "\0*"]
        elif "endswith" in mods:
            parts = ["\0*", *parts]
        tests.append(_matcher(parts))

    def test(v: Any) -> bool:
        if v is None:
            return False
        s = _text(v) if cased else _text(v).lower()
        return any(t(s) for t in tests)

    return test


def _field_test(key: str, values: Any) -> Test:
    name, *mods = key.split("|")
    unknown = set(mods) - KNOWN
    if unknown:
        raise Unsupported(f"modifier {sorted(unknown)[0]}")
    if "exists" in mods:
        want = values is True or _text(values).lower() == "true"
        return lambda e: (e.get(name) not in (None, "")) == want
    if "fieldref" in mods:
        others = values if isinstance(values, list) else [values]
        return lambda e: (
            e.get(name) is not None
            and any(_text(e.get(name)).lower() == _text(e.get(o, "")).lower() for o in others)
        )
    items = values if isinstance(values, list) else [values]
    if not items:
        raise Unsupported(f"empty value list for {name}")
    checks = [_value_test(name, mods, v) for v in items]
    if "all" in mods:
        return lambda e: all(c(e.get(name)) for c in checks)
    return lambda e: any(c(e.get(name)) for c in checks)


def _keywords(values: list[Any]) -> Test:
    """A list without field names: the words may appear in any value of the event."""
    needles = [
        "".join(p for p in _parts(_text(v).lower()) if not p.startswith("\0")) for v in values
    ]

    def test(e: Event) -> bool:
        texts = [_text(v).lower() for v in e.values() if isinstance(v, (str, int))]
        return any(n in t for n in needles for t in texts)

    return test


def _selection(body: Any) -> Test:
    if isinstance(body, dict):
        tests = [_field_test(k, v) for k, v in body.items()]
        return lambda e: all(t(e) for t in tests)
    if isinstance(body, list):
        if all(isinstance(x, dict) for x in body):
            tests = [_selection(x) for x in body]
            return lambda e: any(t(e) for t in tests)
        if all(not isinstance(x, (dict, list)) for x in body):
            return _keywords(body)
    if isinstance(body, (str, int)):
        return _keywords([body])
    raise Unsupported("a selection of mixed shapes")


_TOKEN = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|\b1 of\b|\ball of\b|[A-Za-z0-9_*]+)")


def _condition(text: str, selections: dict[str, Test]) -> Test:
    if "|" in text:
        raise Unsupported("aggregation in the condition")
    tokens, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise Unsupported(f"condition {text!r}")
        tokens.append(m.group(1))
        pos = m.end()
    at = 0

    def peek() -> str | None:
        return tokens[at] if at < len(tokens) else None

    def take() -> str:
        nonlocal at
        if at >= len(tokens):
            raise Unsupported(f"condition {text!r} ends too soon")
        at += 1
        return tokens[at - 1]

    def group(name: str) -> list[Test]:
        names = (
            list(selections) if name == "them" else [k for k in selections if fnmatchcase(k, name)]
        )
        if not names:
            raise Unsupported(f"no selection matches {name}")
        return [selections[k] for k in names]

    def atom() -> Test:
        t = take()
        if t == "(":
            inner = disjunction()
            if take() != ")":
                raise Unsupported("unbalanced parentheses")
            return inner
        if t == "not":
            inner = atom()
            return lambda e: not inner(e)
        if t in ("1 of", "all of"):
            members = group(take())
            if t == "1 of":
                return lambda e: any(s(e) for s in members)
            return lambda e: all(s(e) for s in members)
        if t not in selections:
            raise Unsupported(f"unknown selection {t}")
        return selections[t]

    def conjunction() -> Test:
        parts = [atom()]
        while peek() == "and":
            take()
            parts.append(atom())
        return parts[0] if len(parts) == 1 else (lambda e: all(p(e) for p in parts))

    def disjunction() -> Test:
        parts = [conjunction()]
        while peek() == "or":
            take()
            parts.append(conjunction())
        return parts[0] if len(parts) == 1 else (lambda e: any(p(e) for p in parts))

    result = disjunction()
    if at != len(tokens):
        raise Unsupported(f"trailing words in condition {text!r}")
    return result


def compile_rule(doc: dict) -> Rule:
    """Turn a parsed Sigma YAML document into a Rule, or raise Unsupported."""
    if "correlation" in doc or "detection" not in doc:
        raise Unsupported("not a detection rule")
    detection = dict(doc["detection"])
    condition = detection.pop("condition", None)
    detection.pop("timeframe", None)
    if condition is None:
        raise Unsupported("no condition")
    selections = {name: _selection(body) for name, body in detection.items()}
    conditions = condition if isinstance(condition, list) else [condition]
    tests = [_condition(c, selections) for c in conditions]
    match = tests[0] if len(tests) == 1 else (lambda e: any(t(e) for t in tests))
    return Rule(id=str(doc.get("id", "")), title=str(doc.get("title", "")), level=str(doc.get("level", "")),
                status=str(doc.get("status", "")), tags=[str(t) for t in doc.get("tags", []) or []],
                logsource={k: str(v) for k, v in (doc.get("logsource") or {}).items()}, match=match)  # fmt: skip
