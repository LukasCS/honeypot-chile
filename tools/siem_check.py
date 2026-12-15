"""Loads the recorded events into a real Elasticsearch and runs the queries pySigma made from the rules.

    docker run -d --name hp-es -p 127.0.0.1:9200:9200 -e discovery.type=single-node \
        -e xpack.security.enabled=false -e ES_JAVA_OPTS="-Xms1g -Xmx1g" elasticsearch:9.5.7
    python tools/siem_check.py            # writes results/siem/check.json

For every alerting rule it compares the addresses each query finds with the addresses in
results/alerts.json, which the Python evaluator in detect/ wrote from the same events.
ES|QL is checked for all 16 rules. The Elasticsearch (query_string) queries carry no
aggregation, so they are checked only for the rules that alert on single events.
Standard library only.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ES = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:9200"
INDEX = "honeypot"


def call(method: str, path: str, body=None, ndjson: bool = False):
    data = None
    headers = {}
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
    req = urllib.request.Request(ES + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"null")


def wait_for_es() -> str:
    for _ in range(90):
        try:
            return call("GET", "/")["version"]["number"]
        except Exception:
            time.sleep(2)
    raise SystemExit(f"no Elasticsearch at {ES}")


def load_events() -> int:
    try:
        call("DELETE", f"/{INDEX}")
    except Exception:
        pass
    call("PUT", f"/{INDEX}", {"mappings": {
        "dynamic_templates": [{"strings": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}],
        "properties": {"@timestamp": {"type": "date"}}}})
    lines = []
    for raw in (ROOT / "results" / "events.jsonl").read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        e = json.loads(raw)
        e["@timestamp"] = e["ts"]
        lines += [json.dumps({"index": {"_index": INDEX}}), json.dumps(e)]
    r = call("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
    if r["errors"]:
        raise SystemExit("bulk load had errors")
    return len(lines) // 2


def esql_rules() -> dict[str, str]:
    text = (ROOT / "results" / "siem" / "rules.esql").read_text(encoding="utf-8")
    out = {}
    for block in re.split(r"^// ", text, flags=re.M):
        if block.strip():
            name, _, query = block.partition("\n")
            out[name.strip()] = query.strip()
    return out


def main() -> int:
    version = wait_for_es()
    n = load_events()
    expected: dict[str, set] = {}
    for a in json.loads((ROOT / "results" / "alerts.json").read_text(encoding="utf-8")):
        expected.setdefault(a["rule"], set()).add(a["src_ip"])
    lucene = json.loads((ROOT / "results" / "siem" / "rules.lucene.json").read_text(encoding="utf-8"))
    rows = []
    for rule, query in esql_rules().items():
        q = query.replace("from * metadata", f"from {INDEX} metadata", 1)
        t0 = time.perf_counter()
        r = call("POST", "/_query", {"query": q})
        ms = (time.perf_counter() - t0) * 1000
        cols = [c["name"] for c in r["columns"]]
        got = {v[cols.index("src_ip")] for v in r["values"]} if "src_ip" in cols else set()
        aggregate = "stats " in query
        row = {"rule": rule, "aggregate": aggregate, "expected": sorted(expected.get(rule, set())),
               "esql": sorted(got), "esql_rows": len(r["values"]), "esql_ms": round(ms, 1)}
        row["esql_same"] = got == expected.get(rule, set())
        if not aggregate and rule in lucene:
            body = dict(lucene[rule])
            body["size"] = 1000
            hits = call("POST", f"/{INDEX}/_search", body)["hits"]["hits"]
            lgot = {h["_source"]["src_ip"] for h in hits}
            row["lucene"] = sorted(lgot)
            row["lucene_same"] = lgot == expected.get(rule, set())
        rows.append(row)
        mark = "ok  " if row["esql_same"] and row.get("lucene_same", True) else "DIFF"
        print(f"{mark} {rule:28} expected {row['expected']}  esql {row['esql']}"
              + (f"  lucene {row['lucene']}" if "lucene" in row else ""))
    same_esql = sum(r["esql_same"] for r in rows)
    single = [r for r in rows if "lucene" in r]
    same_lucene = sum(r["lucene_same"] for r in single)
    summary = {"elasticsearch": version, "events": n, "rules": len(rows), "esql_same": same_esql,
               "lucene_checked": len(single), "lucene_same": same_lucene, "rows": rows}
    (ROOT / "results" / "siem" / "check.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(f"Elasticsearch {version}, {n} events: ES|QL found the same addresses as the Python evaluator "
          f"for {same_esql} of {len(rows)} rules; query_string for {same_lucene} of {len(single)} single-event rules")
    return 0 if same_esql == len(rows) and same_lucene == len(single) else 1


if __name__ == "__main__":
    sys.exit(main())
