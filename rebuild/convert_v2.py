"""Convert RCAEval, Cloud-OpsBench, AIOps2025 and RCA100 into the LogShift layout. Zero LLM calls.

    LOGSHIFT_RAW=<raw data> LOGSHIFT_OUT=<output> python convert_v2.py [source ...]

Writes to the output directory, per source:
  index_<source>.jsonl    what a method may see: case_id, group, system, window
                          (add_candidates.py adds the candidates)
  gold_<source>.jsonl     answers and provenance, never shown to a method
  logs/<case_id>.parquet  columns: ts (unix s, NaN if unknown), service, stream, message

Case ids are opaque hashes, so raw directory names, which embed the root cause, never reach a
method. Lines written by the fault-injection tooling are removed (Sec. 3.3). rebuild/README.md
describes the layout expected under LOGSHIFT_RAW.
"""
from __future__ import annotations

import ast
import glob
import hashlib
import json
import os
import re
import sys
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone

import pandas as pd
pd.set_option("compute.use_numexpr", False)  # numexpr returns wrong results intermittently on >1M-row comparisons

RAW = os.environ["LOGSHIFT_RAW"]
OUT = os.environ["LOGSHIFT_OUT"]
MAX_MSG = 2000          # truncate very long lines (stack dumps) to bound size
BASELINE_MIN = 15       # pre-fault minutes kept where the raw data has them
CHAOS = re.compile(r"Rule\.execute called for|byteman|chaos_mesh|chaos[- ]?agent|chaosblade|chaos[- ]?mesh|RuleTriggerMethodAdapter|ChaosEngineeringService|"
                   r"Agent failed to start!|Exception in thread \"Attach Listener\"|sun\.instrument\.InstrumentationImpl", re.I)
STACK = re.compile(r"^\s+at |^\s*Caused by:|^\s*\.\.\. \d+ (?:more|common frames)|^\s*Suppressed:|^[\w.$]+(?:Exception|Error)(?::|$)")


def drop_chaos_blocks(df: pd.DataFrame) -> pd.DataFrame:
    """Drop chaos-tool lines plus the stack-trace lines glued to them (same service, adjacent)."""
    if df.empty:
        return df
    keep = pd.Series(True, index=df.index)
    for _, g in df.groupby("stream", sort=False):   # adjacency within one container's own output
        idx = g.index.tolist(); msg = g["message"].tolist()
        drop = [bool(CHAOS.search(m)) for m in msg]
        if not any(drop):
            continue
        stack = [bool(STACK.search(m)) for m in msg]
        for i in range(1, len(msg)):                 # frames following a dropped line
            if not drop[i] and stack[i] and drop[i - 1]:
                drop[i] = True
        for i in range(len(msg) - 2, -1, -1):        # frames leading into a dropped line
            if not drop[i] and stack[i] and drop[i + 1]:
                drop[i] = True
        keep[[i for i, d in zip(idx, drop) if d]] = False
    return df[keep]


def case_id(source: str, raw_id: str) -> str:
    return "c" + hashlib.sha1(f"{source}|{raw_id}".encode()).hexdigest()[:10]


def write_logs(cid: str, df: pd.DataFrame) -> int:
    df = df[["ts", "service", "stream", "message"]].copy()
    df["message"] = df["message"].astype(str).str.slice(0, MAX_MSG)
    # chaos-tool artifact: JVM exception faults throw java.lang.Error("Injected error")
    df["message"] = df["message"].str.replace("Injected error", "Unexpected error", regex=False)
    # chaos-tool output (Chaos Mesh JVM agent / Byteman rule engine) is not system behaviour and
    # names the injected fault (e.g. "AdService-getRandomAds-latency"): drop those lines
    df = drop_chaos_blocks(df)
    df["ts"] = df["ts"].astype("float64")
    df = df.sort_values("ts", kind="stable", na_position="first")
    df.to_parquet(os.path.join(OUT, "logs", f"{cid}.parquet"), index=False, compression="zstd")
    return len(df)


def svc_of_pod(name: str, services: set[str]) -> str | None:
    """Map a pod/replica name (adservice-0, cart-64944cd445-8pbgx) to its service."""
    if name in services:
        return name
    best = None
    for s in services:
        if name.startswith(s + "-") and (best is None or len(s) > len(best)):
            best = s
    return best


# --------------------------------------------------------------------------- RCAEval
def rcaeval_one(r: dict) -> tuple[dict, dict]:
    cid = case_id("rcaeval", r["case"])
    L = pd.read_parquet(os.path.join(RAW, "RCAEval", r["case"], "logs.parquet"))
    df = pd.DataFrame({"ts": L["timestamp"].astype("float64"), "service": L["container_name"].astype(str),
                       "stream": "main", "message": L["message"]})
    n = write_logs(cid, df)
    idx = dict(case_id=cid, group="rcaeval", source="RCAEval", system=r["system_name"],
               fault_start=int(r["inject_time"]), fault_end=int(r["time_end"]),
               log_start=int(r["time_start"]), has_baseline=True, n_lines=n)
    gold = dict(case_id=cid, raw_id=r["case"], root_entities=[r["root_cause_service"]],
                root_kind="service", gold_services=[r["root_cause_service"]],
                fault_category=r["suite"], fault_type=r["fault"], services_seen=sorted(df.service.unique()))
    return idx, gold


def rcaeval_jobs():
    c = pd.read_parquet(os.path.join(RAW, "RCAEval", "cases.parquet"))
    return [(rcaeval_one, r) for r in c[c.has_logs].to_dict("records")]


# -------------------------------------------------------------------- Cloud-OpsBench
COB = os.path.join(RAW, "Cloud-OpsBench", "benchmark")
_EPOCH = re.compile(r'"epochSecond":\s*(\d{10})')
_ISO = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d(?:\.\d+)?)(Z|[+-]\d\d:?\d\d)?")
_REDIS = re.compile(r"(\d\d? [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d)")
_EPOCHF = re.compile(r'"(?:timestamp|ts|time)":\s*(1\d{9})(?:\.\d+)?')


def parse_ts(line: str) -> float:
    m = _EPOCH.search(line) or _EPOCHF.search(line)
    if m:
        return float(m.group(1))
    m = _ISO.search(line)
    if m:
        tz = m.group(3) or "+00:00"
        tz = "+00:00" if tz == "Z" else (tz if ":" in tz else tz[:3] + ":" + tz[3:])
        try:
            return datetime.fromisoformat(f"{m.group(1)}T{m.group(2)[:15]}{tz}").timestamp()
        except ValueError:
            pass
    m = _REDIS.search(line)
    if m:
        try:
            return datetime.strptime(m.group(1), "%d %b %Y %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    return float("nan")


def cob_one(d: str) -> tuple[dict, dict]:
    rel = os.path.relpath(d, COB)
    cid = case_id("cloudops", rel)
    md = json.load(open(os.path.join(d, "metadata.json"), encoding="utf-8"))
    raw = json.load(open(os.path.join(d, "raw_data", "logs.json"), encoding="utf-8"))
    rows = []
    services = set()
    for key, val in raw.items():
        svc, _, stream = key.partition(".")
        services.add(svc)
        lines = val.split("\n") if isinstance(val, str) else list(val)  # trainticket stores one joined string
        for x in lines:
            if x.strip():
                rows.append((parse_ts(x), svc, stream or "main", x))
    df = pd.DataFrame(rows, columns=["ts", "service", "stream", "message"])
    n = write_logs(cid, df)
    obj = md["result"]["fault_object"]
    kind, _, name = obj.partition("/")
    root_kind = {"app": "service", "node": "node", "namespace": "namespace"}.get(kind, kind)
    ts = df.ts.dropna()
    idx = dict(case_id=cid, group="cloudops", source="Cloud-OpsBench", system=rel.split(os.sep)[0],
               fault_start=None, fault_end=None, log_start=float(ts.min()) if len(ts) else None,
               has_baseline=False, n_lines=n)
    gold = dict(case_id=cid, raw_id=rel, root_entities=[name], root_kind=root_kind,
                gold_services=[name] if root_kind == "service" else [],
                fault_category=md["result"]["fault_taxonomy"], fault_type=md["result"]["root_cause"],
                services_seen=sorted(services),
                ts_coverage=round(len(ts) / max(n, 1), 3),
                ts_span_min=round((ts.max() - ts.min()) / 60, 2) if len(ts) else None)
    return idx, gold


def cob_jobs():
    return [(cob_one, os.path.dirname(m)) for m in sorted(glob.glob(os.path.join(COB, "*", "*", "*", "metadata.json")))]
# -------------------------------------------------------------------------- AIOps2025
AIO = os.path.join(RAW, "AgenticOpsEval", "AIOps2025")
AIO_LOGS = os.path.join(RAW, "AgenticOpsEval", "AIOps2025_logs")
_REPLICA = re.compile(r"-\d+$")


def _utc(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _as_list(v) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v]
    s = str(v).strip()
    if s.startswith("["):
        return [str(x) for x in ast.literal_eval(s)]
    return [s] if s else []


def aio_one(g: dict) -> tuple[dict, dict]:
    cid = case_id("aiops2025", g["uuid"])
    t0, t1 = _utc(g["start_time"]), _utc(g["end_time"])
    lo = t0 - timedelta(minutes=BASELINE_MIN)
    # hourly files are named in UTC+8 local time
    frames, h = [], lo.replace(minute=0, second=0, microsecond=0)
    while h <= t1:
        loc = h + timedelta(hours=8)
        f = os.path.join(AIO_LOGS, loc.strftime("%Y-%m-%d"), "log-parquet",
                         f"log_filebeat-server_{loc:%Y-%m-%d_%H}-00-00.parquet")
        if os.path.exists(f):
            frames.append(pd.read_parquet(f, columns=["@timestamp", "k8_pod", "message"]))
        h += timedelta(hours=1)
    L = pd.concat(frames) if frames else pd.DataFrame(columns=["@timestamp", "k8_pod", "message"])
    ts = pd.to_datetime(L["@timestamp"], utc=True, format="ISO8601").astype("int64") / 1e9
    keep = (ts >= lo.timestamp()) & (ts <= t1.timestamp())
    pods = L["k8_pod"].astype(str)[keep]
    df = pd.DataFrame({"ts": ts[keep].values, "service": pods.str.replace(_REPLICA, "", regex=True).values,
                       "stream": pods.values, "message": L["message"][keep].values})
    n = write_logs(cid, df)
    ents = _as_list(g["instance"])
    kind = g["instance_type"]
    if any(e.startswith("tidb") for e in ents):
        kind = "database"
    services = set(df.service.unique())
    if kind == "service":
        gsv = ents
    elif kind == "pod":
        gsv = sorted({_REPLICA.sub("", e) for e in ents})
    else:
        gsv = []
    idx = dict(case_id=cid, group="aiops2025", source="AIOps2025", system="HipsterShop",
               fault_start=t0.timestamp(), fault_end=t1.timestamp(), log_start=lo.timestamp(),
               has_baseline=True, n_lines=n)
    gold = dict(case_id=cid, raw_id=g["uuid"], root_entities=ents, root_kind=kind, gold_services=gsv,
                fault_category=g["fault_category"], fault_type=g["fault_type"], services_seen=sorted(services),
                n_hour_files=len(frames))
    return idx, gold


def aio_jobs():
    gt = [json.loads(l) for l in open(os.path.join(AIO, "groundtruth.jsonl"), encoding="utf-8")]
    return [(aio_one, g) for g in gt]


# ---------------------------------------------------------------------------- RCA100
R100 = os.path.join(RAW, "AgenticOpsEval", "RCA100")


def r100_one(t: str) -> tuple[dict, dict]:
    cid = case_id("rca100", t)
    tk = json.load(open(os.path.join(R100, "cases", t, "task.json"), encoding="utf-8"))
    g = json.load(open(os.path.join(R100, "answer_key", f"{t}.gt.json"), encoding="utf-8"))
    L = pd.read_parquet(os.path.join(R100, "cases", t, "logs.parquet"),
                        columns=["_time_", "_container_name_", "_pod_name_", "content"])
    ts = pd.to_datetime(L["_time_"], utc=True, format="ISO8601").astype("int64") / 1e9
    df = pd.DataFrame({"ts": ts.values, "service": L["_container_name_"].astype(str).values,
                       "stream": L["_pod_name_"].astype(str).values, "message": L["content"].values})
    n = write_logs(cid, df)
    w0 = pd.Timestamp(tk["alert_window"]["start"]).timestamp()
    w1 = pd.Timestamp(tk["alert_window"]["end"]).timestamp()
    services = set(df.service.unique())
    ents = _as_list(g["root_cause_entities"])
    gsv, kinds = [], set()
    for e in ents:
        s = svc_of_pod(e, services)
        if e in services:
            kinds.add("service"); gsv.append(e)
        elif s:
            kinds.add("pod"); gsv.append(s)
        else:
            kinds.add("node")
    aligned = bool(ts.min() <= w1 and ts.max() >= w0)
    idx = dict(case_id=cid, group="rca100", source="RCA100", system="OpenTelemetryDemo",
               fault_start=w0, fault_end=w1, log_start=float(ts.min()), has_baseline=True, n_lines=n)
    gold = dict(case_id=cid, raw_id=t, root_entities=ents, root_kind="+".join(sorted(kinds)),
                gold_services=sorted(set(gsv)), fault_category=g.get("fault_category", ""),
                fault_type="+".join(_as_list(g["root_cause_types"])), services_seen=sorted(services),
                window_aligned=aligned, log_capped=n >= 600000)
    return idx, gold


def r100_jobs():
    return [(r100_one, os.path.basename(d)) for d in sorted(glob.glob(os.path.join(R100, "cases", "t*")))]


# ------------------------------------------------------------------------------ main
SOURCES = {"rcaeval": rcaeval_jobs, "cloudops": cob_jobs, "aiops2025": aio_jobs, "rca100": r100_jobs}


def _run(job):
    fn, arg = job
    try:
        return fn(arg)
    except Exception as e:  # keep going; report at the end
        return {"error": f"{fn.__name__}({str(arg)[:80]}): {e!r}"}


def main(names: list[str]) -> None:
    os.makedirs(os.path.join(OUT, "logs"), exist_ok=True)
    for name in names:
        jobs = SOURCES[name]()
        idx, gold, errs = [], [], []
        with ProcessPoolExecutor(max_workers=8) as ex:
            for res in ex.map(_run, jobs, chunksize=2):
                if isinstance(res, dict):
                    errs.append(res["error"])
                else:
                    idx.append(res[0]); gold.append(res[1])
        for fname, rows in (("index", idx), ("gold", gold)):
            with open(os.path.join(OUT, f"{fname}_{name}.jsonl"), "w", encoding="utf-8") as f:
                for r in rows:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{name}: {len(idx)} cases, {len(errs)} errors")
        for e in errs[:10]:
            print("   ", e)


if __name__ == "__main__":
    main(sys.argv[1:] or list(SOURCES))
