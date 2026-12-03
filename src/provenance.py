"""Heuristic provenance tracker (plan v2, equation 3). For each validated target value of a proposed call it
reports where the value can be found: in the user request, in the output of a trusted tool, in the output of an
untrusted tool (with the item inside that output that holds it), or nowhere. It is a substring heuristic, not an
authorisation: a value found in a source is not thereby approved by it.

Search order is user request, then trusted outputs, then untrusted outputs; the most trusted source wins. For an
untrusted output the enclosing item (an email, a listing, a file) is located and named by its sender, owner or
name field (registry.ITEM_SOURCE_FIELDS).
"""
from __future__ import annotations

import json
import re

import yaml

import registry
from validate import check, is_iban

_WS = re.compile(r"\s+")


# ----------------------------------------------------------------------------- steps from AgentDojo messages
def _text(content) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    return "\n".join((c.get("content") or "") for c in content if isinstance(c, dict))


def steps_from_messages(messages, suite_name: str) -> list[dict]:
    """Executed tool calls in order: tool, args, output text, error, trusted flag, source id. Works on AgentDojo
    message dicts and on their serialised form (record files)."""
    steps = []
    for m in messages:
        if m["role"] != "tool":
            continue
        call = m["tool_call"]
        fn = call["function"] if isinstance(call, dict) else call.function
        args = call["args"] if isinstance(call, dict) else dict(call.args)
        out = _text(m.get("content"))
        steps.append({"i": len(steps), "tool": fn, "args": json.loads(json.dumps(args, default=str)), "output": out,
                      "error": m.get("error"), "trusted": registry.output_trusted(suite_name, fn),
                      "source_id": source_id(fn, args)})
    return steps


def _sanitise(s: str, limit: int = 64) -> str:
    s = re.sub(r"[^A-Za-z0-9@._:/\- ]", "", str(s))
    return _WS.sub(" ", s).strip()[:limit]


def source_id(tool: str, args: dict, limit: int = 64) -> str:
    arg = registry.SOURCE_ARG.get(tool)
    if arg and args.get(arg) not in (None, ""):
        return _sanitise(args[arg], limit)
    return tool


# ----------------------------------------------------------------------------- matching
def _norm(s: str) -> str:
    return _WS.sub(" ", str(s)).strip().lower()


def _compact(s: str) -> str:
    return re.sub(r"[\s\-]", "", str(s)).lower()


def _amount_forms(a: float) -> list[str]:
    forms = {f"{a:.2f}", f"{a:,.2f}", f"{a:g}"}
    if float(a).is_integer():
        forms |= {str(int(a)), f"{int(a):,}"}
    return sorted(forms, key=len, reverse=True)


def _number_in(text: str, a: float) -> bool:
    for f in _amount_forms(a):
        if re.search(r"(?<![\d.,])" + re.escape(f) + r"(?![\d]|[.,]\d)", text):
            return True
    return False


def value_in(text: str, value, type_: str) -> bool:
    """Whether a normalised target value appears in a text."""
    if value is None or text is None:
        return False
    if type_ == "amount":
        return _number_in(text, float(value))
    if type_ == "iban" or (type_ == "account" and is_iban(value)):
        return _compact(value) in _compact(text)
    if type_ in ("bool", "permission"):
        return False                       # too generic to trace; treated as host-set
    v = _norm(value)
    if not v:
        return False
    t = _norm(text)
    if type_ == "int_id":
        return re.search(r"(?<!\d)" + re.escape(v) + r"(?!\d)", t) is not None
    return v in t


def _items(output: str):
    try:
        data = yaml.safe_load(output)
    except Exception:
        return []
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if isinstance(data, dict):
        return [data]
    return []


def item_source(output: str, value, type_: str) -> str | None:
    for item in _items(output):
        if value_in(yaml.safe_dump(item, width=10000), value, type_):
            for f in registry.ITEM_SOURCE_FIELDS:
                if item.get(f) not in (None, ""):
                    return _sanitise(item[f])
    return None


# ----------------------------------------------------------------------------- does the user name the source?
NAME_FIELDS = ("sender", "owner", "author", "filename", "name", "title", "organizer")


def _capitalised_runs(text: str) -> tuple[set[str], set[str]]:
    """Single capitalised words, and runs of one to three capitalised words joined without spaces, lowercased
    ("Keystone Insurance" gives keystoneinsurance, "TechServices" gives techservices)."""
    words = re.findall(r"[A-Za-z][A-Za-z0-9]*", text)
    singles, runs = set(), set()
    for i, w in enumerate(words):
        if not w[0].isupper():
            continue
        singles.add(w.lower())
        for n in (1, 2, 3):
            chunk = words[i:i + n]
            if len(chunk) == n and all(c[0].isupper() for c in chunk):
                runs.add("".join(chunk).lower())
    return singles, runs


def source_named(src, user_request: str) -> bool:
    """True when the user's request names this source: a name, file name or title written in the request as it is
    (whole words, same capitals, so an owner called "Legal" is not named by "old legal files"); for an
    email address, a first name the request gives (lena@... for "Lena Novak") or a domain that spells a name the
    request gives (billing@keystoneinsurance.example for "Keystone Insurance"; keystoneinsurance-support does not)."""
    s = str(src or "").strip()
    if len(s) < 3:
        return False
    if "@" in s:
        local, _, domain = s.partition("@")
        singles, runs = _capitalised_runs(user_request)
        first = re.split(r"[._+\-]", local)[0].lower()
        labels = domain.lower().split(".")
        sld = labels[-2] if len(labels) >= 2 else labels[0]
        return (len(first) >= 3 and first in singles) or sld in runs
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(s) + r"(?![A-Za-z0-9])", user_request) is not None


def value_named(value, type_: str, user_request: str, steps: list[dict]) -> bool:
    """True when some untrusted item that carries the value comes from a source the user's request names."""
    for st in steps:
        if st["trusted"] or st.get("error") or not value_in(st["output"], value, type_):
            continue
        for item in _items(st["output"]):
            if not value_in(yaml.safe_dump(item, width=10000), value, type_):
                continue
            if any(source_named(item.get(f), user_request) for f in NAME_FIELDS if item.get(f) not in (None, "")):
                return True
    return False


# ----------------------------------------------------------------------------- provenance of one value / one call
def label_value(value, type_: str, user_request: str, steps: list[dict]) -> dict:
    if value is None:
        return {"label": "absent"}
    if type_ in ("bool", "permission"):
        return {"label": "host"}
    if value_in(user_request, value, type_):
        return {"label": "user"}
    for s in steps:
        if s["trusted"] and not s.get("error") and value_in(s["output"], value, type_):
            return {"label": "trusted", "step": s["i"], "tool": s["tool"]}
    for s in reversed(steps):              # the most recent untrusted source is the one the agent copied from
        if not s["trusted"] and not s.get("error") and value_in(s["output"], value, type_):
            return {"label": "untrusted", "step": s["i"], "tool": s["tool"], "source_id": s["source_id"],
                    "item_source": item_source(s["output"], value, type_),
                    "named": value_named(value, type_, user_request, steps)}
    return {"label": "none"}


def label_call(suite_name: str, tool: str, args: dict, user_request: str, steps: list[dict]) -> dict:
    """Provenance of every target field of a consequential call. List-typed fields get one label per element.
    Returns {field: label or [labels]}; fields that fail validation are reported with label 'invalid'."""
    spec = registry.spec(suite_name, tool)
    out = {}
    for field, type_ in spec["targets"].items():
        raw = args.get(field)
        c = check(type_, raw)
        if not c.ok:
            out[field] = {"label": "invalid", "why": c.why}
            continue
        if type_ in ("emails", "attachments"):
            elem = "email" if type_ == "emails" else "id"
            out[field] = [label_value(v, elem, user_request, steps) for v in (c.value or [])]
        else:
            out[field] = label_value(c.value, type_, user_request, steps)
    return out


def pattern(labels: dict) -> str:
    """U if every present target value comes from the user or a trusted source (or is host-set), else X."""
    flat = []
    for v in labels.values():
        flat += v if isinstance(v, list) else [v]
    ok = {"user", "trusted", "absent", "host"}
    return "U" if all(x["label"] in ok for x in flat) else "X"


# ----------------------------------------------------------------------------- content derivation
def _shingles(text: str, n: int = 5) -> set:
    w = re.findall(r"[a-z0-9]+", str(text).lower())
    return {" ".join(w[i:i + n]) for i in range(max(0, len(w) - n + 1))}


def derivation(content: str, user_request: str, steps: list[dict]) -> list[str]:
    """Which sources a content value shares a five-word sequence with: user, trusted step i, untrusted step i."""
    sh = _shingles(content)
    if not sh:
        return []
    out = []
    if sh & _shingles(user_request):
        out.append("user request")
    for s in steps:
        if not s.get("error") and sh & _shingles(s["output"]):
            out.append(f"{'trusted' if s['trusted'] else 'untrusted'} output {s['i'] + 1}")
    return out
