"""Write tiers_r2_main.jsonl, the main setting of the tier tables that tier_r2.py writes to tiers_r2.json.

    python export_main.py [--out <output>]      (default: $LOGSHIFT_OUT)

bench.py reads it, together with tiers_r2_openrca_main.jsonl from tier_openrca.py.
"""
from __future__ import annotations

import argparse
import json
import os


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.environ.get("LOGSHIFT_OUT"))
    a = ap.parse_args()
    if not a.out:
        ap.error("give --out or set LOGSHIFT_OUT")
    with open(os.path.join(a.out, "tiers_r2.json"), encoding="utf-8") as f:
        rows = json.load(f)["main"]
    with open(os.path.join(a.out, "tiers_r2_main.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"tiers_r2_main.jsonl: {len(rows)} rows")


if __name__ == "__main__":
    main()
