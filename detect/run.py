"""Apply the Sigma rules to a recorded run and compare with what each attacker should trigger.

python -m detect.run results/events.jsonl     writes results/alerts.json, results/matrix.json
                                              and docs/run.json (the data the map page plays)
Exit code 0 means every attacker triggered exactly the rules its scenario expects.
"""

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

import yaml

from .attack import TECHNIQUES, url
from .geo import ChainLocator, DbipLocator, SimulationLocator
from .sigma import evaluate, load_rules, parse_ts

ROOT = Path(__file__).resolve().parent.parent


def read_events(path):
    events = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("{"):
            events.append(json.loads(line))
    events.sort(key=lambda e: e["ts"])
    return events


def compare(plan, alerts):
    """Per attacker: expected rules, rules that fired, missing and unexpected ones."""
    by_ip = {a["ip"]: a for a in plan["attackers"]}
    fired = {a["id"]: Counter() for a in plan["attackers"]}
    strangers = Counter()
    for alert in alerts:
        attacker = by_ip.get(alert["src_ip"])
        if attacker:
            fired[attacker["id"]][alert["rule"]] += 1
        else:
            strangers[alert["rule"]] += 1
    rows = []
    for a in plan["attackers"]:
        got, want = set(fired[a["id"]]), set(a["expect"])
        rows.append({"id": a["id"], "name": a["name"], "ip": a["ip"], "expected": sorted(want), "fired": dict(sorted(fired[a["id"]].items())),
                     "missing": sorted(want - got), "unexpected": sorted(got - want), "ok": got == want})
    return rows, dict(strangers)


def page_data(events, alerts, rules, plan, locator, rows):
    start = parse_ts(events[0]["ts"])
    places = {}
    shown = []
    for i, e in enumerate(events):
        if e["proto"] == "sensor":
            continue
        place = locator.locate(e["src_ip"])
        if place:
            places[e["src_ip"]] = place
        item = {"i": i, "t": round(parse_ts(e["ts"]) - start, 3), "ip": e["src_ip"], "proto": e["proto"], "event": e["event"]}
        for key in ("username", "password", "command", "method", "path", "user_agent", "status"):
            if key in e:
                item[key] = e[key]
        shown.append(item)
    used = sorted({t for r in rules for t in r.techniques})
    return {
        "recorded": events[0]["ts"],
        "sensor": events[0]["sensor"],
        "honeypot": {"label": "Honeypot (Iquique, Chile)", "lat": -20.21, "lon": -70.15},
        "simulated": True,
        "events": shown,
        "alerts": [dict(a, t=round(parse_ts(a["ts"]) - start, 3)) for a in alerts],
        "places": places,
        "attackers": rows,
        "rules": [{"name": r.name, "title": r.title, "level": r.level, "techniques": r.techniques, "tactics": r.tactics,
                   "correlation": r.is_correlation, "alerts": r.generates} for r in rules],
        "techniques": [{"id": t, "name": TECHNIQUES.get(t, t), "url": url(t)} for t in used],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", nargs="?", default=str(ROOT / "results/events.jsonl"))
    parser.add_argument("--rules", default=str(ROOT / "rules/sigma"))
    parser.add_argument("--scenarios", default=str(ROOT / "attacks/scenarios.yaml"))
    parser.add_argument("--dbip", help="DB-IP city lite CSV, for real addresses")
    parser.add_argument("--out", default=str(ROOT / "results"))
    parser.add_argument("--page", default=str(ROOT / "docs/run.json"))
    args = parser.parse_args()

    events = read_events(args.events)
    rules = load_rules(args.rules)
    plan = yaml.safe_load(Path(args.scenarios).read_text())
    began = time.perf_counter()
    alerts = evaluate(rules, events)
    took = time.perf_counter() - began
    rows, strangers = compare(plan, alerts)
    locator = ChainLocator(SimulationLocator(args.scenarios), *( [DbipLocator(args.dbip)] if args.dbip else []))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "alerts.json").write_text(json.dumps(alerts, indent=1) + "\n")
    summary = {
        "events": len(events),
        "alerts": len(alerts),
        "rules": len(rules),
        "alerting_rules": sum(r.generates for r in rules),
        "attackers_as_expected": sum(r["ok"] for r in rows),
        "attackers": len(rows),
        "alerts_from_unknown_addresses": strangers,
        "evaluation_seconds": round(took, 4),
        "per_attacker": rows,
    }
    (out / "matrix.json").write_text(json.dumps(summary, indent=1) + "\n")
    Path(args.page).write_text(json.dumps(page_data(events, alerts, rules, plan, locator, rows), indent=1) + "\n")

    for r in rows:
        mark = "ok  " if r["ok"] else "FAIL"
        print(f"{mark} {r['id']} {r['name']}: fired {sorted(r['fired']) or 'nothing'}"
              + (f" missing {r['missing']}" if r["missing"] else "") + (f" unexpected {r['unexpected']}" if r["unexpected"] else ""))
    print(f"{len(events)} events, {len(alerts)} alerts from {summary['alerting_rules']} alerting rules, "
          f"{summary['attackers_as_expected']} of {len(rows)} attackers as expected, evaluated in {took * 1000:.1f} ms")
    sys.exit(0 if summary["attackers_as_expected"] == len(rows) and not strangers else 1)


if __name__ == "__main__":
    main()
