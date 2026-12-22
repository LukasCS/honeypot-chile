# Honeypot Chile

A honeypot with three doors that only listen (an SSH server with a fake
shell, a router Telnet login and a router web login page), **18 Sigma
rules** mapped to **MITRE ATT&CK** that turn what the doors hear into
alerts, and a **map page** that plays a recorded run: where each attacker
came from, what it typed and which rule fired.

> **Everything here was run against simulated attackers only.** Nine
> attacker containers and the honeypot share one Docker network that has no
> route to the internet. The places on the map (Frankfurt, Shanghai, Lima
> and the others) are invented labels for those containers, written in
> `attacks/scenarios.yaml`. It has not run on a real server open to the
> internet yet.

**Local stand-ins:** the attackers are `attacks/simulate.py` in nine
containers on the network `trap` (172.30.0.0/24); their places come from
`attacks/scenarios.yaml`, not from an IP database. The Elasticsearch
queries that pySigma generated were run in a real Elasticsearch 9.5.7 on
the recorded events (see Measured results).

**See it:** https://lukascs.github.io/honeypot-chile/ (the map page playing
the recorded run; the same page is `docs/index.html`, which plays
`docs/run.json`).

## Run it

```
pip install -r requirements-dev.txt
python tools/see_it_run.py
```

This builds the images, starts the honeypot, checks its hardening, plays
the nine attackers once, evaluates the Sigma rules, converts them with
pySigma, runs the unit tests and checks the map page in Chromium. It needs
Docker with compose. Every check prints `ok` or `FAIL`; exit code 0 means
all passed. The fresh run goes to `results/run-<time>/`; `--save` makes it
replace the committed run. Use `--chrome` to check the page in an installed
Chrome, or `--page-in-docker <playwright image>` to check it inside a
Playwright image.

## What the doors do

| Door | Port in the container | What a visitor sees | What is logged |
|------|------|------|------|
| SSH | 2222 | `OpenSSH_8.9p1 Ubuntu` banner; 5 weak passwords work (`root/admin`, `root/123456`, `admin/admin`, `pi/raspberry`, `ubnt/ubnt`) | client version, every username and password, every command |
| Telnet | 2323 | a router `login:` prompt, then a BusyBox shell for 4 default passwords | the same |
| Web | 8080 | a "Condor N300" router login page; every other path is 404 | method, path, user agent, and the username and password posted |

Nothing a visitor types is ever executed. The shell (`honeypot/shell.py`)
answers from a table: `uname -a` gets a made-up kernel, `wget` and `curl`
print "Connection timed out", `busybox` names a missing applet. Every event
is one JSON line (`ts`, `proto`, `src_ip`, `event`, and the details).

The honeypot container runs with a read-only file system, every Linux
capability dropped, `no-new-privileges`, as user 10001, with 256 MB of
memory and 256 processes at most. `see_it_run.py` reads all of this back
with `docker inspect` and also checks that a connection to the internet
from inside the container fails.

## The rules

`rules/sigma/` holds 18 rules in the Sigma format (version 2), with ATT&CK
tags. 15 match single events, 3 are correlation rules that count events per
address within a time window. Two of the 15 only feed correlations and do
not alert on their own.

| Rule | What it catches | ATT&CK |
|------|------|------|
| `hp_ssh_bruteforce` | 10 or more failed SSH logins from one address within 1 minute | T1110.001 |
| `hp_credential_stuffing` | 8 or more different usernames from one address within 2 minutes | T1110.004 |
| `hp_web_vuln_scan` | 5 or more different paths from one address within 1 minute | T1595.002 |
| `hp_default_account_login` | a login that worked with a default account name (`root`, `admin`, `pi`, `ubnt` and others) | T1078.001 |
| `hp_discovery_commands` | `uname -a`, `/proc/cpuinfo`, `nproc` and similar | T1082 |
| `hp_busybox_probe` | `/bin/busybox` followed by a made-up upper-case word, the shell test of Mirai-family bots | T1082 |
| `hp_ingress_tool_transfer` | `wget`, `curl`, `tftp`, `ftpget` inside the shell | T1105 |
| `hp_chmod_executable` | `chmod +x`, `a+x`, `755` or `777` | T1222.002 |
| `hp_cryptominer` | miner names and mining-pool options | T1496 |
| `hp_ssh_authorized_keys` | writes to `.ssh/authorized_keys` | T1098.004 |
| `hp_cron_persistence` | `crontab` changes and writes to cron files | T1053.003 |
| `hp_history_cleared` | `history -c`, `unset HISTFILE`, `HISTFILE=/dev/null`, or touching `.bash_history` | T1070.003 |
| `hp_shell_script_run` | `sh x.sh` or `bash x.sh` after a download | T1059.004 |
| `hp_secrets_file_probe` | web requests for `.env`, `.git/config` and similar | T1552.001 |
| `hp_log4shell_string` | `${jndi:` in the path or the user agent (CVE-2021-44228) | T1190 |
| `hp_path_traversal` | `../` and its encoded forms in a path | T1190 |

`detect/sigma.py` is a small engine that evaluates these rules on the event
lines: field modifiers (`contains`, `startswith`, `endswith`, `all`, `re`),
wildcards, conditions with `and`, `or`, `not`, `1 of` and `all of`, and the
correlation types `event_count` and `value_count`. It refuses any Sigma
feature it does not support instead of ignoring it.

`tools/sigma_convert.py` checks the same files with **pySigma**, the
reference Sigma library, and converts them to ES|QL and Elasticsearch
(Lucene) queries in `results/siem/`.

## The nine attackers

`attacks/scenarios.yaml` says what each attacker does and which rules it
should set off. `detect/run.py` fails if any attacker sets off a rule it
should not, misses one it should, or if any alert comes from an address
that is not one of the nine.

| Attacker | Address | Place on the map (invented) | Expected rules |
|------|------|------|------|
| SSH password guesser | 172.30.0.21 | Frankfurt | `hp_ssh_bruteforce` |
| Credential stuffer | 172.30.0.22 | Sao Paulo | `hp_credential_stuffing` |
| Miner dropper | 172.30.0.23 | Shanghai | default login, discovery, download, chmod, miner |
| Persistence kit | 172.30.0.24 | Amsterdam | default login, SSH key, cron, history cleared |
| IoT botnet over Telnet | 172.30.0.25 | Hanoi | default login, BusyBox probe, download, chmod, script run |
| Web vulnerability scanner | 172.30.0.26 | Ashburn | web scan, secrets file |
| Web exploit thrower | 172.30.0.27 | Bucharest | Log4Shell string, path traversal |
| Slow guesser | 172.30.0.28 | Lima | nothing (5 tries 5 s apart, under the threshold) |
| Ordinary visitor | 172.30.0.29 | Santiago | nothing (opens the login page once) |

All download addresses in the scripts are in 203.0.113.0/24 (an address
block reserved for documentation) or under example.net, and the honeypot
never fetches them. `simulate.py` refuses any target that is not a
private address.

## Measured results

From `python tools/see_it_run.py --save --page-in-docker <playwright image>`
on 2026-12-15 in a Linux cloud container (Docker 29.10.1, compose 5.8.1),
then `python tools/prove.py` (`results/matrix.json`, `results/alerts.json`,
`results/events.jsonl`):

| | Result |
|---|---|
| Checks in `see_it_run.py` | 27 of 27 |
| Attackers that finished their steps with the answers they expected | 9 of 9 |
| Events recorded | 161 (134 SSH, 12 Telnet, 14 web, 1 sensor start) |
| Alerts | 24 (16 high, 8 medium) from 16 of 16 alerting rules |
| Attackers that set off exactly their expected rules | 9 of 9, and 0 alerts from other addresses |
| ATT&CK techniques covered | 14 |
| Rule check with pySigma 2.4.0 | 18 rules read, 0 errors; 16 ES|QL and 16 Elasticsearch queries |
| Unit tests (`pytest`) | 35 of 35 |
| Map page checks in Chromium 160 | 9 of 9 (every event and alert shown, no script errors) |
| Time to evaluate 18 rules on the 161 events | 5.9 ms and 6.6 ms, the medians of 50 evaluations in two runs of `tools/prove.py` |
| Time for the nine attackers to finish | 33 s (the slow guesser waits on purpose) |

The time to evaluate is for this small run on that machine only; it says
nothing about a busy real server.

### On a Windows laptop and in a real Elasticsearch, 2026-12-15

Windows 11, Intel Core Ultra 9 275HX, Docker Desktop 29.9.2 (Compose 5.6.1),
Python 3.13.15. `python tools/see_it_run.py`: **27 of 27 checks**, the same
161 events, 24 alerts from 16 rules, 9 of 9 attackers as expected, 35 of 35
unit tests, 9 of 9 page checks; the nine attackers took 33 s; the 18 rules
evaluated in 3.8 ms. The first try stopped at the image build: the build
secret defaulted to `/dev/null`, which Windows does not have; it now
defaults to the empty file `tools/no-extra-ca.pem`, the same thing on every
system.

The queries pySigma made from the rules, run on the 161 recorded events in
Elasticsearch 9.5.7 (single node, in Docker) with `python
tools/siem_check.py` (`results/siem/check.json`):

| Queries | Rules checked | Found the same attacker addresses as the Python evaluator |
|---|---|---|
| ES\|QL (`results/siem/rules.esql`) | 16 alerting rules, 3 of them counting rules | 16 of 16 |
| Elasticsearch query_string (`results/siem/rules.lucene.json`) | the 13 single-event rules (these queries carry no counting) | 13 of 13 |

The median ES|QL query took 30.7 ms there. So the rules give the same
answer in a real SIEM as in this repository's own evaluator, on this run.

## Running it on a real server (not done yet)

Use a separate, empty VPS that holds nothing else, never a home computer.
Move the real SSH server to another port first, then map ports 22, 23 and
80 on the VPS to 2222, 2323 and 8080 in the container, and remove
`internal: true` from the `trap` network so replies can leave. For real
addresses, `detect/run.py --dbip <file>` places them with the free DB-IP
city lite CSV (licence CC BY 4.0, which asks for a link to db-ip.com on the
map page).

## Tested versions

- Python 3.13.18 (the `python:3.13-slim` image, and on the host)
- paramiko 5.1.0, PyYAML 6.0.5, pytest 9.1.1
- pySigma 2.4.0, pySigma-backend-elasticsearch 2.2.1
- Playwright 1.66.0 with Chromium 160.0.8195.19
- Docker 29.10.1, Docker Compose 5.8.1 (Linux); Docker Desktop 29.9.2,
  Compose 5.6.1 (Windows 11)
- Elasticsearch 9.5.7 (the `elasticsearch:9.5.7` image) for `tools/siem_check.py`
- Node 22.23.5 with topojson-client 3.1.0 and world-atlas 2.0.2 (only to
  build `docs/land.js` once, with `tools/make_land.mjs`)

## Not run yet

- A real server open to the internet: every attacker here was simulated.
- Places from the real DB-IP file: the code path is tested with a small
  sample file that a unit test writes, not with the real download.
- The queries in a busy Elasticsearch with other logs in it: they ran on
  the honeypot's own 161 events only. pySigma's conversion does not map the
  Sigma `logsource` service, so a query does not filter on the door by
  itself.

## Files

- `honeypot/` the three doors, the fake shell and the event writer
- `attacks/` the nine simulated attackers
- `rules/sigma/` the 18 rules
- `detect/` the Sigma engine, ATT&CK names, places, and the run that writes
  the results and the page data
- `tools/` `see_it_run.py`, `prove.py`, `check_page.py`, `sigma_convert.py`,
  `make_land.mjs`
- `docs/` the map page; `shots/` pictures of it at 1280x800

Map data: Natural Earth 1:110m land, public domain, through world-atlas.

## Licence

MIT

## Screenshots

![Map a third of the way](shots/1-map-a-third-of-the-way.png)

![Map two thirds of the way](shots/2-map-two-thirds-of-the-way.png)

![End of run](shots/3-end-of-run.png)

![Rules and attack techniques](shots/4-rules-and-attack-techniques.png)
