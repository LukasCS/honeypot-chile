"""Open the map page in Chromium, play the whole run fast, and check what it shows.

python tools/check_page.py [URL]          default: serves docs/ (or --docs DIR) on a free local port
python tools/check_page.py --shots        also saves the pictures in shots/ (1280x800)
Exit code 0 means every check passed. Needs Playwright with Chromium (or Chrome: --chrome).
"""

import argparse
import functools
import http.server
import json
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(("ok   " if good else "FAIL ") + name, detail, flush=True)


def serve_docs(docs):
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    handler = functools.partial(Quiet, directory=str(docs))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}/"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", nargs="?")
    parser.add_argument("--shots", action="store_true")
    parser.add_argument("--docs", default="docs", help="folder with index.html and run.json")
    parser.add_argument("--chrome", action="store_true", help="use the installed Chrome instead of Playwright's Chromium")
    args = parser.parse_args()
    docs = ROOT / args.docs
    url = args.url or serve_docs(docs)
    run = json.loads((docs / "run.json").read_text())
    errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome" if args.chrome else None, headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: m.type == "error" and errors.append(m.text))
        page.goto(url + "?speed=64&autoplay=1")
        page.wait_for_function("window.__replay && window.__replay.done", timeout=60000)
        state = page.evaluate("window.__replay")
        check("the whole run plays to its end", state["done"], f"{state['duration']:.1f} s of run")
        check("every recorded event is counted", state["events"] == len(run["events"]) == int(page.text_content("#n-events")), str(state["events"]))
        check("every alert is listed", state["alerts"] == len(run["alerts"]) == page.locator("#alerts li").count(), str(state["alerts"]))
        attackers = len({e["ip"] for e in run["events"]})
        check("a pin for every attacker", page.locator("#pins circle.pin").count() == attackers, str(attackers))
        rows = page.locator("#matrix tbody tr")
        oks = page.locator("#matrix td.ok").count()
        check("the table shows each attacker against its rules, all as expected", rows.count() == len(run["attackers"]) == oks, f"{oks} of {rows.count()}")
        techs = page.locator("#techniques tbody tr").count()
        check("every ATT&CK technique of the rules is listed with a link", techs == len(run["techniques"]) and page.locator("#techniques a[href^='https://attack.mitre.org/techniques/']").count() == techs, str(techs))
        check("the page says the attacks were simulated", "simulated" in page.text_content("#honest"))
        land = page.get_attribute("#land", "d") or ""
        check("the map has its land", len(land) > 10000, f"{len(land)} characters")
        check("no script errors", not errors, "; ".join(errors[:3]))
        if args.shots:
            out = ROOT / "shots"
            out.mkdir(exist_ok=True)
            alert_times = [a["t"] for a in run["alerts"]]
            moments = [("1-map-a-third-of-the-way", alert_times[len(alert_times) // 3] + 0.4),
                       ("2-map-two-thirds-of-the-way", alert_times[len(alert_times) * 2 // 3] + 0.4),
                       ("3-end-of-run", state["duration"])]
            for name, t in moments:
                page.goto(url + f"?t={t:.1f}&speed=4")
                page.wait_for_function("window.__replay")
                page.screenshot(path=str(out / f"{name}.png"))
            page.goto(url + f"?t={state['duration']:.1f}")
            page.wait_for_function("window.__replay")
            page.locator("section.tables").scroll_into_view_if_needed()
            page.screenshot(path=str(out / "4-rules-and-attack-techniques.png"))
            print("pictures saved in shots/")
        browser.close()
    print(sum(results), "of", len(results))
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
