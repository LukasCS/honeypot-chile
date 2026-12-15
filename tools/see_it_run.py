"""See it run: build the honeypot, play the nine simulated attackers against it, detect, and check the page.

python tools/see_it_run.py                 fresh run in results/run-<time>/, committed files untouched
python tools/see_it_run.py --save          the fresh run replaces results/ and docs/run.json
python tools/see_it_run.py --chrome        check the page in the installed Chrome (used in CI)
python tools/see_it_run.py --page-in-docker IMAGE    check the page inside a Playwright image
python tools/see_it_run.py --no-page       skip the page check (said so in the output)

Needs Docker with compose, and Python with requirements-dev.txt installed.
Every check prints "ok" or "FAIL". Exit code 0 means every check passed.
Nothing here touches the internet: the attackers and the honeypot share a network with no route out.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ATTACKERS = ["a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "n1"]
results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(("ok   " if good else "FAIL ") + name, detail, flush=True)
    return good


def sh(*cmd, **kw):
    return subprocess.run(list(cmd), cwd=ROOT, text=True, capture_output=True, **kw)


def compose(*args):
    return sh("docker", "compose", "--profile", "attack", *args)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--page-in-docker", metavar="IMAGE")
    parser.add_argument("--no-page", action="store_true")
    args = parser.parse_args()

    if args.save:
        out = ROOT / "results"
        page_json = ROOT / "docs/run.json"
    else:
        out = ROOT / "results" / time.strftime("run-%Y%m%d-%H%M%S")
        page_json = out / "run.json"
    out.mkdir(parents=True, exist_ok=True)

    if not check("docker compose is there", sh("docker", "compose", "version").returncode == 0):
        sys.exit(1)
    compose("down", "-v")
    try:
        build = compose("build", "-q")
        if not check("images build", build.returncode == 0, build.stderr.strip()[-400:]):
            sys.exit(1)
        up = sh("docker", "compose", "up", "-d", "--wait", "honeypot")
        check("honeypot starts and its health check passes", up.returncode == 0, up.stderr.strip()[-300:])

        cid = sh("docker", "compose", "ps", "-q", "honeypot").stdout.strip()
        info = json.loads(sh("docker", "inspect", cid).stdout)[0]
        host = info["HostConfig"]
        check("honeypot file system is read-only", host["ReadonlyRootfs"] is True)
        check("honeypot has every Linux capability dropped", host["CapDrop"] == ["ALL"], str(host["CapDrop"]))
        check("honeypot cannot gain privileges", "no-new-privileges:true" in (host["SecurityOpt"] or []))
        check("honeypot runs as user 10001, not root", info["Config"]["User"] == "10001", info["Config"]["User"])
        check("honeypot publishes no port on this machine", not any(host.get("PortBindings") or {}))
        nets = list(info["NetworkSettings"]["Networks"])
        net = json.loads(sh("docker", "network", "inspect", nets[0]).stdout)[0]
        check("the shared network is internal (no route out)", net["Internal"] is True, nets[0])
        probe = sh("docker", "compose", "exec", "-T", "honeypot", "python", "-c",
                   "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)")
        check("from inside, a connection to the internet fails", probe.returncode != 0)

        started = time.monotonic()
        play = compose("up", *ATTACKERS)
        seconds = time.monotonic() - started
        codes = {}
        for line in compose("ps", "-a", "--format", "json").stdout.splitlines():
            row = json.loads(line)
            codes[row["Service"]] = row["ExitCode"]
        for name in ATTACKERS:
            check(f"attacker {name} played its steps and got the answers it expected", codes.get(name) == 0,
                  f"exit {codes.get(name)}")
        print(f"     the nine attackers took {seconds:.0f} s", flush=True)

        events = sh("docker", "compose", "exec", "-T", "honeypot", "cat", "/data/events.jsonl").stdout
        (out / "events.jsonl").write_text(events)
        rows = [json.loads(line) for line in events.splitlines() if line.strip()]
        check("the honeypot wrote events", len(rows) > 100, f"{len(rows)} events")
        check("every event is valid JSON with a time, a door and an address",
              all({"ts", "proto", "src_ip", "event"} <= set(r) for r in rows))
        check("no event from the honeypot's own health check",
              not any(r.get("src_ip", "").startswith("127.") for r in rows))
        if play.returncode != 0:
            print(play.stdout[-1500:])
    finally:
        down = compose("down", "-v")
        check("everything stopped and the event volume removed", down.returncode == 0)

    detect = sh(sys.executable, "-m", "detect.run", str(out / "events.jsonl"), "--out", str(out), "--page", str(page_json))
    print("\n".join("     " + line for line in detect.stdout.strip().splitlines()))
    check("Sigma rules: every attacker set off exactly the rules it should, and nothing else alerted",
          detect.returncode == 0)

    conv = sh(sys.executable, "tools/sigma_convert.py", "--out", str(out / "siem"))
    check("pySigma reads every rule and converts the 16 alerting rules to ES|QL and Elasticsearch queries",
          conv.returncode == 0, conv.stdout.strip())

    tests = sh(sys.executable, "-m", "pytest", "-q")
    check("unit tests pass", tests.returncode == 0, tests.stdout.strip().splitlines()[-1] if tests.stdout else "")

    if args.no_page:
        print("     page check skipped (--no-page)")
    else:
        target = page_json if args.save else None
        if target is None:
            # check the page with this fresh run, in a copy of docs/
            copy = out / "docs"
            shutil.rmtree(copy, ignore_errors=True)
            shutil.copytree(ROOT / "docs", copy)
            shutil.copy(page_json, copy / "run.json")
        else:
            copy = ROOT / "docs"
        rel = copy.relative_to(ROOT)
        if args.page_in_docker:
            cmd = ["docker", "run", "--rm", "--network", "host", "-v", f"{ROOT}:/w", "-w", "/w",
                   args.page_in_docker, "python", "tools/check_page.py", "--docs", str(rel)]
        else:
            cmd = [sys.executable, "tools/check_page.py", "--docs", str(rel)] + (["--chrome"] if args.chrome else [])
        page = sh(*cmd)
        print("\n".join("     " + line for line in page.stdout.strip().splitlines()))
        check("the map page plays the whole run in a browser and shows every event and alert",
              page.returncode == 0, page.stderr.strip()[-300:])

    print(f"\n{sum(results)} of {len(results)} checks passed. Files: {out.relative_to(ROOT)}")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    os.environ.setdefault("COMPOSE_PROGRESS", "quiet")
    main()
