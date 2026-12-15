"""Where an address is, for the map.

Two ways, behind one small interface (locate(ip) -> {label, lat, lon, simulated} or None):

- SimulationLocator: the invented places of attacks/scenarios.yaml, keyed by the containers'
  fixed addresses. This is what the recorded run uses: private addresses have no real location.
- DbipLocator: a free IP-to-city CSV (DB-IP "IP to City Lite", CC BY 4.0, columns
  ip_start, ip_end, continent, country, region, city, lat, lon). For the real server later.
  Not run on the real file yet: the tests use a three-line file with documentation addresses.
"""

import bisect
import csv
import ipaddress
from pathlib import Path

import yaml

LOCAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


class SimulationLocator:
    def __init__(self, scenarios_path):
        plan = yaml.safe_load(Path(scenarios_path).read_text())
        self.places = {a["ip"]: dict(a["place"], simulated=True, attacker=a["id"], name=a["name"]) for a in plan["attackers"]}

    def locate(self, ip):
        return self.places.get(ip)


class DbipLocator:
    def __init__(self, csv_path):
        entries = []
        with open(csv_path, newline="", encoding="utf-8") as f:
            for row in csv.reader(f):
                start, end = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
                if start.version != 4:
                    continue
                entries.append((int(start), (int(end), row[3], row[5], float(row[6]), float(row[7]))))
        entries.sort()
        self.starts = [start for start, _ in entries]
        self.rows = [row for _, row in entries]

    def locate(self, ip):
        address = ipaddress.ip_address(ip)
        if address.version != 4 or any(address in net for net in LOCAL):
            return None
        i = bisect.bisect_right(self.starts, int(address)) - 1
        if i < 0 or int(address) > self.rows[i][0]:
            return None
        _, country, city, lat, lon = self.rows[i]
        return {"label": f"{city}, {country}", "lat": lat, "lon": lon, "simulated": False}


class ChainLocator:
    """Ask each locator in turn."""

    def __init__(self, *locators):
        self.locators = locators

    def locate(self, ip):
        for locator in self.locators:
            place = locator.locate(ip)
            if place:
                return place
        return None
