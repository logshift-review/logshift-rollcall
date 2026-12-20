"""Add OpenRCA (Bank, Market cloudbed-1/2) as group "openrca" to the output directory. Zero LLM calls.

Case unit: one row of record.csv (one failure). Telecom is skipped (no logs).
Window: OpenRCA queries give 30-min windows that contain the failure; we cannot reuse the query
window per record without leaking position, so the fault window is [t_root, t_root + 15 min]
and the baseline is the 15 min before t_root (same baseline length as the other groups).
Logs: telemetry/<day>/log/log_service.csv only (log_proxy.csv = envoy access logs, kept out:
it is a request-level proxy trace, closer to traces than to service logs).
Service of a log line: cmdb_id with the pod suffix stripped (cartservice2-0 -> cartservice,
adservice-1 -> adservice); Bank cmdb_ids are already component names (Tomcat01 ...).
Gold: Market pod/service roots -> gold_services = [service]; node roots -> root_kind node,
gold_services = [] (as Cloud-OpsBench nodes). Bank roots are components = services.
Candidates: services seen in the system's logs over all days, plus Bank's documented component list.
Run after convert_v2.py, with the same environment:
    LOGSHIFT_RAW=<raw data> LOGSHIFT_OUT=<output> python convert_openrca.py
The OpenRCA data are read from LOGSHIFT_OPENRCA if set, else from <LOGSHIFT_RAW>/OpenRCA.
"""
from __future__ import annotations

import glob, hashlib, json, os, re

import pandas as pd
pd.set_option("compute.use_numexpr", False)  # numexpr returns wrong results intermittently on >1M-row comparisons
import convert_v2 as cv

RAW = os.environ.get("LOGSHIFT_OPENRCA") or os.path.join(cv.RAW, "OpenRCA")
OUT = cv.OUT
SYSTEMS = {"Bank": "Bank", "Market/cloudbed-1": "Market-cloudbed-1", "Market/cloudbed-2": "Market-cloudbed-2"}
WIN, BASE = 15 * 60, 15 * 60
BANK_COMPONENTS = ["apache01", "apache02", "Tomcat01", "Tomcat02", "Tomcat03", "Tomcat04", "MG01", "MG02",
                   "IG01", "IG02", "Mysql01", "Mysql02", "Redis01", "Redis02"]
MARKET_SERVICES = ["frontend", "shippingservice", "checkoutservice", "currencyservice", "adservice", "emailservice",
                   "cartservice", "productcatalogservice", "recommendationservice", "paymentservice"]
POD = re.compile(r"^(.*?)(?:2)?-\d+$")


def service_of(cmdb: str, system: str) -> str:
    if system == "Bank":
        return cmdb
    m = POD.match(cmdb)
    return m.group(1) if m else cmdb


def day_files(sysdir):
    return sorted(glob.glob(os.path.join(RAW, sysdir, "telemetry", "*", "log", "log_service.csv")))


def load_system(sysdir, system, windows):
    """Read each day file once, keep only rows inside any case window (union)."""
    lo = min(a for a, _ in windows); hi = max(b for _, b in windows)
    W = sorted(windows); parts = []
    for f in day_files(sysdir):
        for ch in pd.read_csv(f, usecols=["timestamp", "cmdb_id", "log_name", "value"], chunksize=2_000_000):
            ch = ch[(ch.timestamp >= lo) & (ch.timestamp <= hi)]
            if not len(ch):
                continue
            keep = pd.Series(False, index=ch.index)
            for a, b in W:
                keep |= (ch.timestamp >= a) & (ch.timestamp <= b)
            if keep.any():
                parts.append(ch[keep])
        print("  read", f, flush=True)
    d = pd.concat(parts, ignore_index=True)
    return pd.DataFrame(dict(ts=d.timestamp.astype("float64"), service=[service_of(x, system) for x in d.cmdb_id],
                             stream=d.cmdb_id.astype(str) + "/" + d.log_name.astype(str), message=d.value.astype(str)))


def one(args):
    system, i, row, sysdir, L = args
    raw_id = f"{sysdir}#{i}"
    cid = cv.case_id("OpenRCA", raw_id)
    t = float(row["timestamp"]); t0, t1 = t - BASE, t + WIN
    L = L[(L.ts >= t0) & (L.ts <= t1)]
    n = cv.write_logs(cid, L) if len(L) else 0
    if not n:
        pd.DataFrame(dict(ts=pd.Series(dtype="float64"), service=pd.Series(dtype=str), stream=pd.Series(dtype=str),
                          message=pd.Series(dtype=str))).to_parquet(os.path.join(OUT, "logs", cid + ".parquet"), index=False)
    lvl = row["level"]; comp = row["component"]
    if system == "Bank":
        kind, gs = "service", [comp]
    elif lvl == "node":
        kind, gs = "node", []
    else:
        kind, gs = ("pod" if lvl == "pod" else "service"), [service_of(comp, system)]
    seen = sorted(set(L.service)) if n else []
    return cid, dict(case_id=cid, group="openrca", source="OpenRCA", system=system, fault_start=t, fault_end=t1,
                     log_start=t0, has_baseline=True, n_lines=n),         dict(case_id=cid, raw_id=raw_id, root_entities=[comp], root_kind=kind, gold_services=gs,
             fault_category=lvl, fault_type=row["reason"], services_seen=seen)


def main():
    existing = set()
    for g in ["rcaeval", "cloudops", "aiops2025", "rca100"]:
        existing |= {json.loads(l)["case_id"] for l in open(os.path.join(OUT, f"index_{g}.jsonl"), encoding="utf-8")}
    res = []
    for sysdir, system in SYSTEMS.items():
        rec = pd.read_csv(os.path.join(RAW, sysdir, "record.csv"))
        L = load_system(sysdir, system, [(float(r.timestamp) - BASE, float(r.timestamp) + WIN) for r in rec.itertuples()])
        print(system, "rows in windows", len(L), flush=True)
        res += [one((system, i, r, sysdir, L)) for i, r in rec.iterrows()]
    ids = [r[0] for r in res]
    assert len(set(ids)) == len(ids) and not set(ids) & existing, "case id collision"
    # candidates: union of services seen in each system (gold-free), Bank adds its documented list
    seen = {}
    for _, ix, gd in res:
        seen.setdefault(ix["system"], set()).update(gd["services_seen"])
    seen["Bank"] |= set(BANK_COMPONENTS)
    for k in seen:          # services that never log must still be candidates (OpenRCA's documented list)
        if k.startswith("Market"):
            seen[k] |= set(MARKET_SERVICES)
    with open(os.path.join(OUT, "index_openrca.jsonl"), "w", encoding="utf-8") as fi, \
         open(os.path.join(OUT, "gold_openrca.jsonl"), "w", encoding="utf-8") as fg:
        for _, ix, gd in res:
            ix["candidates"] = sorted(seen[ix["system"]])
            fi.write(json.dumps(ix) + "\n"); fg.write(json.dumps(gd) + "\n")
    print("cases", len(res), {s: sum(r[1]["system"] == s for r in res) for s in seen},
          "empty-log cases", sum(r[1]["n_lines"] == 0 for r in res))
    for s, v in seen.items():
        print(s, len(v), sorted(v))


if __name__ == "__main__":
    main()
