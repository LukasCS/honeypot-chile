"""Check the rule files with pySigma, the reference Sigma library, and convert them for Elasticsearch.

python tools/sigma_convert.py [--out DIR]   writes DIR/rules.esql and DIR/rules.lucene.json (default results/siem)
Exit code 0 means pySigma read all 18 rules without an error and both conversions produced
one query per alerting rule (the two rules used only by correlations make no query of their own).
"""

import argparse
import json
import sys
from pathlib import Path

from sigma.backends.elasticsearch import ESQLBackend, LuceneBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(ROOT / "results/siem"))
    args = parser.parse_args()
    files = sorted((ROOT / "rules/sigma").glob("*.yml"))
    collection = SigmaCollection.from_yaml("\n---\n".join(f.read_text() for f in files))
    collection.resolve_rule_references()
    errors = [e for r in collection.rules for e in r.errors]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    esql = ESQLBackend().convert(collection)
    lucene = LuceneBackend().convert(collection, "dsl_lucene")
    names = [r.name for r in collection.rules if r.name not in ("hp_ssh_failed_login", "hp_http_probe_path")]
    (out / "rules.esql").write_text("".join(f"// {n}\n{q}\n\n" for n, q in zip(names, esql)))
    (out / "rules.lucene.json").write_text(json.dumps(dict(zip(names, lucene)), indent=1) + "\n")
    print(f"pySigma read {len(collection.rules)} rules, {len(errors)} errors; "
          f"{len(esql)} ES|QL queries, {len(lucene)} Elasticsearch queries for {len(names)} alerting rules")
    sys.exit(0 if not errors and len(collection.rules) == 18 and len(esql) == len(lucene) == len(names) else 1)


if __name__ == "__main__":
    main()
