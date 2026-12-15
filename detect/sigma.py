"""A small Sigma engine for the honeypot's JSON events.

It evaluates the part of the Sigma specification these rules use, and refuses anything else
instead of guessing:

- detection maps (AND of fields) and lists of maps (OR); a list of values is OR, or AND with |all
- value modifiers: contains, startswith, endswith, all, re; plain values allow * and ? wildcards
- string matching ignores case, as Sigma says; |re is case-sensitive, as Sigma says
- conditions with and, or, not, parentheses, "1 of x*", "all of x*", "1 of them", "all of them"
- logsource: product must be honeypot-chile; service, if given, must equal the event's proto
- correlation rules of type event_count and value_count with group-by, timespan and gte or gt

A correlation fires once when its condition is met inside the time span, then starts counting
again from zero, so one long attack gives one alert per burst instead of one per event.
The same rule files are also checked and converted by pySigma (tools/sigma_convert.py).
"""

import fnmatch
import re
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

import yaml

PRODUCT = "honeypot-chile"
SPAN = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class Unsupported(ValueError):
    """The rule uses a part of Sigma this engine does not evaluate."""


def parse_ts(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def _value_matches(actual, expected, mods):
    if actual is None:
        return False
    actual = str(actual)
    if "re" in mods:
        return re.search(str(expected), actual) is not None
    expected = str(expected)
    a, e = actual.lower(), expected.lower()
    if "contains" in mods:
        return e in a if not any(ch in e for ch in "*?") else fnmatch.fnmatchcase(a, f"*{e}*")
    if "startswith" in mods:
        return a.startswith(e)
    if "endswith" in mods:
        return a.endswith(e)
    if any(ch in e for ch in "*?"):
        return fnmatch.fnmatchcase(a, e)
    return a == e


def _field_matches(event, key, expected):
    field, *mods = key.split("|")
    unknown = set(mods) - {"contains", "startswith", "endswith", "all", "re"}
    if unknown:
        raise Unsupported(f"modifier {unknown}")
    values = expected if isinstance(expected, list) else [expected]
    test = all if "all" in mods else any
    return test(_value_matches(event.get(field), v, mods) for v in values)


def _search_matches(event, search):
    if isinstance(search, dict):
        return all(_field_matches(event, k, v) for k, v in search.items())
    if isinstance(search, list) and all(isinstance(s, dict) for s in search):
        return any(_search_matches(event, s) for s in search)
    raise Unsupported("keyword searches (plain lists of strings)")


_TOKEN = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|\b1 of\b|\ball of\b|[\w*]+)\s*")


def _tokens(condition):
    pos, out = 0, []
    while pos < len(condition):
        m = _TOKEN.match(condition, pos)
        if not m:
            raise Unsupported(f"condition {condition!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def compile_condition(condition, names):
    """Turn a Sigma condition into a function of {search name: bool}."""
    if "|" in condition:
        raise Unsupported("aggregation in condition (use a correlation rule)")
    tokens = _tokens(condition)

    def pick(pattern):
        chosen = names if pattern == "them" else [n for n in names if fnmatch.fnmatchcase(n, pattern)]
        if not chosen:
            raise Unsupported(f"no search matches {pattern!r}")
        return chosen

    def expr(i):
        left, i = term(i)
        while i < len(tokens) and tokens[i] == "or":
            right, i = term(i + 1)
            left = (lambda a, b: lambda r: a(r) or b(r))(left, right)
        return left, i

    def term(i):
        left, i = factor(i)
        while i < len(tokens) and tokens[i] == "and":
            right, i = factor(i + 1)
            left = (lambda a, b: lambda r: a(r) and b(r))(left, right)
        return left, i

    def factor(i):
        tok = tokens[i]
        if tok == "not":
            inner, i = factor(i + 1)
            return (lambda f: lambda r: not f(r))(inner), i
        if tok == "(":
            inner, i = expr(i + 1)
            if tokens[i] != ")":
                raise Unsupported("unbalanced parentheses")
            return inner, i + 1
        if tok in ("1 of", "all of"):
            chosen = pick(tokens[i + 1])
            test = any if tok == "1 of" else all
            return (lambda c, t: lambda r: t(r[n] for n in c))(chosen, test), i + 2
        if tok not in names:
            raise Unsupported(f"unknown search {tok!r}")
        return (lambda n: lambda r: r[n])(tok), i + 1

    fn, end = expr(0)
    if end != len(tokens):
        raise Unsupported(f"condition {condition!r}")
    return fn


class Rule:
    def __init__(self, doc, path=""):
        self.doc, self.path = doc, path
        self.name = doc.get("name") or Path(path).stem
        self.title = doc["title"]
        self.level = doc.get("level", "medium")
        self.tags = doc.get("tags", [])
        self.techniques = [t[len("attack."):].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
        self.tactics = [t[len("attack."):] for t in self.tags if t.startswith("attack.") and not re.fullmatch(r"attack\.t\d.*", t)]
        self.is_correlation = "correlation" in doc
        if self.is_correlation:
            c = doc["correlation"]
            if c["type"] not in ("event_count", "value_count"):
                raise Unsupported(f"correlation type {c['type']}")
            self.ctype = c["type"]
            self.base = c["rules"]
            self.group_by = c.get("group-by", [])
            n, unit = re.fullmatch(r"(\d+)([smhd])", c["timespan"]).groups()
            self.span = int(n) * SPAN[unit]
            cond = dict(c["condition"])
            self.count_field = cond.pop("field", None)
            if self.ctype == "value_count" and not self.count_field:
                raise Unsupported("value_count without field")
            (op, limit), = cond.items()
            if op not in ("gte", "gt"):
                raise Unsupported(f"correlation condition {op}")
            self.reached = (lambda n: n >= limit) if op == "gte" else (lambda n: n > limit)
        else:
            logsource = doc.get("logsource", {})
            if logsource.get("product") != PRODUCT:
                raise Unsupported(f"logsource product {logsource.get('product')}")
            self.service = logsource.get("service")
            detection = dict(doc["detection"])
            condition = detection.pop("condition")
            if isinstance(condition, list):
                raise Unsupported("several conditions")
            self.searches = detection
            self.condition = compile_condition(condition, list(detection))

    def matches(self, event):
        if self.service and event.get("proto") != self.service:
            return False
        return self.condition({name: _search_matches(event, search) for name, search in self.searches.items()})


def load_rules(folder):
    rules = [Rule(yaml.safe_load(p.read_text()), str(p)) for p in sorted(Path(folder).glob("*.yml"))]
    by_name = {r.name: r for r in rules}
    used_by_correlation = set()
    for r in rules:
        if r.is_correlation:
            for base in r.base:
                if base not in by_name:
                    raise Unsupported(f"{r.name} names unknown rule {base}")
                used_by_correlation.add(base)
    for r in rules:
        # Sigma: a rule used by a correlation does not alert on its own (generate: false is the default).
        r.generates = r.is_correlation or (r.name not in used_by_correlation) or bool(r.doc.get("generate"))
    return rules


def evaluate(rules, events):
    """Run every rule over the events (in time order). Returns a list of alert dicts."""
    alerts = []
    detections = [r for r in rules if not r.is_correlation]
    correlations = [r for r in rules if r.is_correlation]
    windows = {r.name: defaultdict(deque) for r in correlations}
    for index, event in enumerate(events):
        ts = parse_ts(event["ts"])
        hit = {r.name for r in detections if r.matches(event)}
        for r in detections:
            if r.name in hit and r.generates:
                alerts.append(_alert(r, event["ts"], event.get("src_ip"), [index], event))
        for r in correlations:
            if not hit.intersection(r.base):
                continue
            group = tuple(event.get(f) for f in r.group_by)
            window = windows[r.name][group]
            window.append((ts, index, event.get(r.count_field) if r.count_field else None))
            while window and ts - window[0][0] > r.span:
                window.popleft()
            amount = len(window) if r.ctype == "event_count" else len({v for _, _, v in window})
            if r.reached(amount):
                first = events[window[0][1]]
                alerts.append(_alert(r, event["ts"], event.get("src_ip"), [i for _, i, _ in window], event,
                                     amount=amount, first_ts=first["ts"]))
                window.clear()
    return alerts


def _alert(rule, ts, src_ip, indices, event, **extra):
    alert = {
        "rule": rule.name,
        "title": rule.title,
        "level": rule.level,
        "techniques": rule.techniques,
        "tactics": rule.tactics,
        "ts": ts,
        "src_ip": src_ip,
        "proto": event.get("proto"),
        "events": indices,
    }
    if "command" in event and not rule.is_correlation:
        alert["evidence"] = event["command"]
    elif not rule.is_correlation and event.get("proto") == "http":
        alert["evidence"] = f"{event.get('method')} {event.get('path')}  UA: {event.get('user_agent', '')}"
    elif not rule.is_correlation:
        alert["evidence"] = f"{event.get('proto')} login {event.get('username')}:{event.get('password')}"
    alert.update(extra)
    if rule.is_correlation:
        what = "refused logins" if rule.ctype == "event_count" else f"different {rule.count_field} values"
        alert["evidence"] = f"{extra['amount']} {what} within {rule.span} s"
    return alert
