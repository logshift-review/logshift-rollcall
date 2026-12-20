"""LogShift after a rebuild: index, gold services, tiers, and the scored incidents.

    LOGSHIFT_OUT=<output> python bench.py

Prints the tiers per source and writes <output>/scored.csv in the layout of data/manifest.csv, so
the two files can be compared byte for byte. An incident is scored if its tier is A or B and at
least one of its gold services is a candidate (Sec. 3.2); incidents whose root is not a service,
such as Cloud-OpsBench node faults, cannot be answered by a service ranker and are listed apart.
"""
from __future__ import annotations

import collections
import csv
import json
import os

OUT = os.environ["LOGSHIFT_OUT"]
GROUPS = ["rcaeval", "cloudops", "aiops2025", "rca100", "openrca"]
TIERS = ["A", "B", "X1", "X2", "X3"]


def _load(name: str) -> list[dict]:
    p = os.path.join(OUT, name)
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def index() -> dict[str, dict]:
    return {r["case_id"]: r for g in GROUPS for r in _load(f"index_{g}.jsonl")}


def gold() -> dict[str, set[str]]:
    return {r["case_id"]: set(r["gold_services"]) for g in GROUPS for r in _load(f"gold_{g}.jsonl")}


def tiers() -> dict[str, dict]:
    return {r["case_id"]: r for r in _load("tiers_r2_main.jsonl") + _load("tiers_r2_openrca_main.jsonl")}


def scored() -> list[str]:
    T, G, IX = tiers(), gold(), index()
    return sorted(c for c in IX if T[c]["tier"] in ("A", "B") and G[c] & set(IX[c]["candidates"]))


def unscorable() -> list[str]:
    T, G, IX = tiers(), gold(), index()
    return sorted(c for c in IX if T[c]["tier"] in ("A", "B") and not G[c] & set(IX[c]["candidates"]))


def main() -> None:
    IX, T = index(), tiers()
    by_src = collections.defaultdict(collections.Counter)
    for c, r in IX.items():
        by_src[r["source"]][T[c]["tier"]] += 1
    total = collections.Counter()
    print(f"{'source':15s} {'incidents':>9s}  " + "  ".join(f"{t:>4s}" for t in TIERS))
    for s in sorted(by_src):
        n = by_src[s]
        total.update(n)
        print(f"{s:15s} {sum(n.values()):>9d}  " + "  ".join(f"{n[t]:>4d}" for t in TIERS))
    print(f"{'total':15s} {sum(total.values()):>9d}  " + "  ".join(f"{total[t]:>4d}" for t in TIERS))
    sc, un = scored(), unscorable()
    print(f"answerable (A or B): {total['A'] + total['B']}; scored: {len(sc)}; "
          f"answerable but root not a candidate service: {len(un)}")
    with open(os.path.join(OUT, "scored.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case_id", "source", "system", "tier"])
        for c in sc:
            w.writerow([c, IX[c]["source"], IX[c]["system"], T[c]["tier"]])
    print(f"wrote {os.path.join(OUT, 'scored.csv')}")


if __name__ == "__main__":
    main()
