"""Re-measure every number the README states, from the committed recorded run.

python tools/prove.py
Reads results/events.jsonl, evaluates the Sigma rules again (50 times, for the time),
and compares with results/matrix.json and docs/run.json. Exit code 0 means every number matches.
No Docker needed: this works on the recorded events.
"""

import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from detect.run import compare  # noqa: E402
from detect.sigma import evaluate, load_rules  # noqa: E402

results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(("ok   " if good else "FAIL ") + name, detail)


def main():
    events = [json.loads(line) for line in (ROOT / "results/events.jsonl").read_text().splitlines() if line.strip()]
    matrix = json.loads((ROOT / "results/matrix.json").read_text())
    page = json.loads((ROOT / "docs/run.json").read_text())
    rules = load_rules(ROOT / "rules/sigma")
    plan = yaml.safe_load((ROOT / "attacks/scenarios.yaml").read_text())

    doors = Counter(e["proto"] for e in events)
    kinds = Counter(f"{e['proto']} {e['event']}" for e in events)
    print("events by door:", dict(sorted(doors.items())))
    print("events by kind:", dict(kinds.most_common()))
    attackers = {e["src_ip"] for e in events if e["src_ip"].startswith("172.30.0.")}

    times = []
    for _ in range(50):
        began = time.perf_counter()
        alerts = evaluate(rules, events)
        times.append(time.perf_counter() - began)
    rows, strangers = compare(plan, alerts)
    median_ms = statistics.median(times) * 1000

    check("events in the recorded run", len(events) == matrix["events"], str(len(events)))
    check("addresses that reached the honeypot, all simulated attackers", len(attackers) == 9, str(len(attackers)))
    check("Sigma rules, alerting rules", (len(rules), sum(r.generates for r in rules)) == (matrix["rules"], matrix["alerting_rules"]) == (18, 16),
          f"{len(rules)}, {sum(r.generates for r in rules)}")
    check("alerts", len(alerts) == matrix["alerts"] == len(page["alerts"]), str(len(alerts)))
    fired = {a["rule"] for a in alerts}
    check("alerting rules that fired at least once", len(fired) == 16, str(len(fired)))
    check("attackers that set off exactly their expected rules", sum(r["ok"] for r in rows) == 9 and not strangers,
          f"{sum(r['ok'] for r in rows)} of {len(rows)}")
    check("the two quiet ones (slow guesser, ordinary visitor) set off nothing",
          all(not r["fired"] for r in rows if r["id"] in ("a8", "n1")))
    techniques = {t for r in rules for t in r.techniques}
    check("ATT&CK techniques the rules cover", len(techniques) == len(page["techniques"]), str(len(techniques)))
    by_level = Counter(a["level"] for a in alerts)
    print("alerts by level:", dict(by_level))
    print(f"evaluating {len(rules)} rules on {len(events)} events: median {median_ms:.1f} ms of 50 runs "
          f"(fastest {min(times) * 1000:.1f}, slowest {max(times) * 1000:.1f}) on this machine")
    print(sum(results), "of", len(results))
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
