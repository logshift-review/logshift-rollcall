"""Add the candidate list to the index files that convert_v2.py writes.

    python add_candidates.py [--out <output>]      (default: $LOGSHIFT_OUT)

The candidates of an incident are the union of services_seen over all incidents of the same source
and system, sorted. OpenRCA is skipped: convert_openrca.py writes its candidates itself, adding the
documented component lists of Bank and Market. Rewrites index_<source>.jsonl in place.
"""
from __future__ import annotations

import argparse
import collections
import json
import os

GROUPS = ["rcaeval", "cloudops", "aiops2025", "rca100"]


def load(p):
    with open(p, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.environ.get("LOGSHIFT_OUT"))
    a = ap.parse_args()
    if not a.out:
        ap.error("give --out or set LOGSHIFT_OUT")
    for g in GROUPS:
        ip, gp = os.path.join(a.out, f"index_{g}.jsonl"), os.path.join(a.out, f"gold_{g}.jsonl")
        if not (os.path.exists(ip) and os.path.exists(gp)):
            print(f"{g}: index or gold file missing in {a.out}, skipped")
            continue
        index, gold = load(ip), {r["case_id"]: r for r in load(gp)}
        seen = collections.defaultdict(set)
        for r in index:
            seen[r["system"]].update(gold[r["case_id"]].get("services_seen") or [])
        for r in index:
            r["candidates"] = sorted(seen[r["system"]])
        with open(ip, "w", encoding="utf-8", newline="\n") as f:
            for r in index:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{g}: {len(index)} incidents, systems: "
              + ", ".join(f"{s} ({len(v)})" for s, v in sorted(seen.items())))


if __name__ == "__main__":
    main()
