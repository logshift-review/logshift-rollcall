"""Tier rules used in the paper (App. A.3): every incident goes to A, B or an excluded tier X1-X3.

The rules were revised once, after a first manual inspection, and frozen before any method was
evaluated. Differences from the first version (tier_v2.py):
  1. error line is level-aware; HTTP/gRPC codes only count inside a status field
     (the first version matched "504" in timestamps like 00:10:00.504)
  2. collector artifact "Error from server (...)" lines are dropped
  3. Kubernetes pod hash suffixes are masked (<POD>), so no-baseline noise line works
  4. silence counts as self-evidence (A, evidence="silence")
  5. mentions also accept unique name tokens (productcatalogservice -> product, catalog)
Run after convert_v2.py and convert_openrca.py:
    LOGSHIFT_OUT=<output> python tier_r2.py      (pass 1 cached in <output>/summ_r2/)
"""
from __future__ import annotations

import collections, hashlib, json, os, pickle, re
from concurrent.futures import ProcessPoolExecutor

import pandas as pd
pd.set_option("compute.use_numexpr", False)  # numexpr returns wrong results intermittently on >1M-row comparisons
import tier_v2 as v1

OUT, GROUPS, BASELINE_MIN = v1.OUT, v1.GROUPS, v1.BASELINE_MIN
SUMM = os.path.join(OUT, "summ_r2")
load, short_name, B, E = v1.load, v1.short_name, v1.B, v1.E

WORDS = re.compile(
    r"error|exception|fail|refused|timeout|timed out|unavailable|reset by peer|broken pipe|"
    r"cannot|unable|denied|circuit|retry|no healthy upstream|deadline|panic|fatal|\boom\b|killed|crash|"
    r"unhealthy|back-?off", re.I)
STATUS = re.compile(
    r"(?:status(?:_?code)?|code|resp\.status)[\"']?\s*[:=]\s*[\"']?(?:50[0234]\b|unavailable|deadline_?exceeded|internal\b)"
    r"|HTTP/\d(?:\.\d)?\"?\s+50[0234]\b|\"\s50[0234]\s", re.I)
# level token near the line head: UPPERCASE anywhere, lowercase only when delimited by [] or tabs
_LV = "TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|FATAL|CRITICAL|SEVERE|CRIT|EMERG|ALERT"
LEVEL_HEAD = re.compile(rf"(?<![A-Za-z0-9_])({_LV})(?![A-Za-z0-9_])|[\[\t]({_LV.lower()})[\]\t]")
LEVEL_JSON = re.compile(r"[\"'](?:level|severity|lvl|log\.level)[\"']\s*:\s*[\"'](\w+)", re.I)
LEVEL_KV = re.compile(r"(?<![A-Za-z0-9_])(?:level|lvl)=(\w+)", re.I)
GLOG = re.compile(r"^\s*([IWEF])\d{4}\s")
LOW = {"TRACE", "DEBUG", "INFO", "NOTICE", "I"}
HIGH = {"WARN", "WARNING", "ERROR", "ERR", "FATAL", "CRITICAL", "SEVERE", "CRIT", "EMERG", "ALERT", "W", "E", "F"}
ARTIFACT = re.compile(r"^\s*(?:Error:\s*)?Error from server \(")
POD = (re.compile(r"(?<=[a-z])-[a-z0-9]{8,10}-[a-z0-9]{5}(?![A-Za-z0-9])"), "-<POD>")
MASKS = [POD] + v1.MASKS

# fixed word list for splitting concatenated service names
VOCAB = ["product", "catalog", "catalogue", "recommendation", "checkout", "currency", "email", "payment",
         "shipping", "cart", "carts", "frontend", "front", "end", "redis", "queue", "master", "session",
         "fraud", "detection", "accounting", "inventory", "quote", "rabbitmq", "exporter", "nacos", "nacosdb"]
STOP = {"service", "services", "db", "mongo", "mysql", "ts", "other", "server", "svc"}


def level_of(msg: str):
    m = LEVEL_JSON.search(msg) or LEVEL_KV.search(msg[:300]) or GLOG.search(msg) or LEVEL_HEAD.search(msg[:120])
    return next(g for g in m.groups() if g).upper() if m else None


def is_err(msg: str) -> bool:
    if STATUS.search(msg):
        return True
    lv = level_of(msg)
    if lv in HIGH:
        return True
    if lv in LOW:
        return False
    return bool(WORDS.search(msg))
def mask(s: pd.Series) -> pd.Series:
    for p, r in MASKS:
        s = s.str.replace(p, r, regex=True)
    return s


def tokens(name: str) -> set[str]:
    """Split a service name into word tokens: on '-', then greedily by VOCAB."""
    out = set()
    for part in re.split(r"[-_]", name.lower()):
        rest = part
        while rest:
            for w in sorted(VOCAB + ["service", "db"], key=len, reverse=True):
                if rest.startswith(w):
                    out.add(w); rest = rest[len(w):]; break
            else:
                out.add(rest); break
    return {t for t in out if t not in STOP and len(t) >= 4}


def name_patterns(gold: dict, system_services: set[str]):
    """Full-name patterns (as in tier_v2.py) and unique-token patterns per root entity."""
    full = v1.name_patterns(gold, system_services)
    others = system_services - set(gold["gold_services"])
    other_tok = set().union(*[tokens(o) for o in others]) if others else set()
    other_nm = {o.lower() for o in others} | {short_name(o).lower() for o in others}
    tok = {}
    for n in sorted(set(gold["root_entities"]) | set(gold["gold_services"])):   # sorted: stable order
        u = {t for t in tokens(n) if t not in other_tok and t not in other_nm}
        if u:
            tok[n] = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(sorted(map(re.escape, u))) + r")(?![A-Za-z0-9])", re.I)
    return full, tok
def summarize(args) -> str:
    ix, gold, system_services = args
    cid = ix["case_id"]
    path = os.path.join(SUMM, cid + ".pkl")
    if os.path.exists(path):
        return cid
    L = pd.read_parquet(os.path.join(OUT, "logs", cid + ".parquet"))
    L = L[~L.message.astype(str).str.match(ARTIFACT)]
    if ix["fault_start"] is None:
        inW = pd.Series(True, index=L.index); inB = ~inW; durW = durB = None
    else:
        t0, t1 = ix["fault_start"], ix["fault_end"]
        b0 = max(ix["log_start"], t0 - BASELINE_MIN * 60) if ix["group"] != "rcaeval" else ix["log_start"]
        inW = (L.ts >= t0) & (L.ts <= t1); inB = (L.ts >= b0) & (L.ts < t0)
        durW, durB = max(t1 - t0, 1.0), max(t0 - b0, 0.0)
    L = L[inW | inB].assign(W=inW[inW | inB])
    uniq = pd.Series(L.message.astype(str).unique())
    tpl_of = dict(zip(uniq, mask(uniq).str.slice(0, 300)))
    err_of = dict(zip(uniq, [is_err(m) for m in uniq]))
    L = L.assign(tpl=L.message.map(tpl_of), err=L.message.map(err_of).astype(bool))

    services = set(L.service.unique())
    self_svcs = set(gold["gold_services"]) & system_services
    if gold["root_kind"] not in ("service", "pod"):
        for e in gold["root_entities"]:
            el = e.lower()
            self_svcs |= {s for s in services if el in s.lower()}
            self_svcs |= set(L.service[L.stream.astype(str).str.lower().str.contains(re.escape(el))].unique())

    agg = (L.groupby(["service", "tpl", "err"], observed=True)
             .agg(nW=("W", "sum"), nB=("W", lambda w: int((~w).sum()))).reset_index())
    vol = L.groupby("service").W.agg(nW="sum", nB=lambda w: int((~w).sum())).to_dict("index")
    full, tok = name_patterns(gold, system_services)
    E_ = L[L.W & L.err & ~L.service.isin(self_svcs)]
    ment = {}
    any_full = pd.Series(False, index=E_.index)
    for p in full.values():
        any_full |= E_.message.str.contains(p, na=False)
    for kind, pats in (("full", full), ("token", tok)):
        for ent, p in pats.items():
            pool = E_ if kind == "full" else E_[~any_full]      # a line is counted once
            hit = pool[pool.message.str.contains(p, na=False)]
            if len(hit):
                ment[(kind, ent)] = hit.groupby(["service", "tpl"]).size().to_dict()
    w_set = sorted(set(zip(L.service[L.W], L.tpl[L.W])))
    res = dict(case_id=cid, agg=agg, ment=ment, vol=vol, self_svcs=sorted(self_svcs),
               durW=durW, durB=durB, nW=int(L.W.sum()), nB=int((~L.W).sum()),
               w_hash=hashlib.sha1(json.dumps(w_set).encode()).hexdigest())
    with open(path + ".tmp", "wb") as f:
        pickle.dump(res, f)
    os.replace(path + ".tmp", path)
    return cid
MAIN = dict(R=2.0, M=3, K=3, Q=0.5, S=0.2)
SETTINGS = {"main": MAIN}
for k, vals in dict(R=[1.5, 3.0], M=[1, 5], K=[1, 5], Q=[0.3, 0.7], S=[0.1, 0.3]).items():
    for v in vals:
        SETTINGS[f"{k}={v}"] = {**MAIN, k: v}
SIL_MIN_B = 20      # root needs >= 20 baseline lines before its silence means anything


def silent(summ, s, has_b, logs_usually) -> bool:
    """The root went (nearly) quiet while the rest of the system kept logging."""
    vol, me = summ["vol"], set(summ["self_svcs"])
    rW = sum(v["nW"] for k, v in vol.items() if k in me)
    oW = sum(v["nW"] for k, v in vol.items() if k not in me)
    if has_b:
        rB = sum(v["nB"] for k, v in vol.items() if k in me)
        oB = sum(v["nB"] for k, v in vol.items() if k not in me)
        if rB < SIL_MIN_B or oB == 0:
            return False
        dW, dB = summ["durW"], summ["durB"]
        return rW / dW <= s["S"] * rB / dB and oW / dW >= 0.5 * oB / dB
    # no baseline: root is a service that logs in most cases of its system, but is absent here
    return rW == 0 and oW > 0 and bool(me) and all(logs_usually.get(x, 0) > s["Q"] for x in me)


def classify(summ, s, common_tpl, logs_usually):
    if summ["nW"] == 0:
        return "X1", {}
    agg = summ["agg"]
    has_b = summ["durB"] is not None and summ["durB"] > 0 and summ["nB"] > 0
    st = dict(summ, R=s["R"], M=s["M"])
    if has_b:
        an = agg[v1.anomalous(agg, st, True, set())]
    else:   # common_tpl holds (service, template) pairs here
        e = agg.err & (agg.nW > 0)
        an = agg[e & ~pd.Series([k in common_tpl for k in zip(agg.service, agg.tpl)], index=agg.index)]
    me = set(summ["self_svcs"])
    per = an.groupby("service").nW.sum()
    root_n = int(per[per.index.isin(me)].sum())
    other = per[~per.index.isin(me)]
    trap = float(other.max() / root_n) if len(other) and root_n else (float("inf") if len(other) else 0.0)
    keys = set(zip(an.service, an.tpl))
    mn = collections.Counter(); by = collections.Counter()
    for (kind, _), d in summ["ment"].items():
        for (svc, tpl), n in d.items():
            if (svc, tpl) in keys:
                mn[kind] += n; by[svc] += n
    sil = silent(summ, s, has_b, logs_usually)
    info = dict(root_anom=root_n, silent=sil, mention_full=mn["full"], mention_token=mn["token"],
                mentioners=dict(by.most_common(5)), has_baseline=has_b,
                trap=round(trap, 2) if trap != float("inf") else "inf")
    if root_n >= 1:
        return "A", dict(info, evidence="errors")
    if sil:
        return "A", dict(info, evidence="silence")
    if mn["full"] + mn["token"] >= s["K"]:
        return "B", dict(info, evidence="full" if mn["full"] >= s["K"] else "token")
    return "X3", info
def main() -> None:
    os.makedirs(SUMM, exist_ok=True)
    I, G = [], {}
    for g in GROUPS:
        I += load(f"index_{g}.jsonl")
        G.update({x["case_id"]: x for x in load(f"gold_{g}.jsonl")})
    sysk = lambda ix: (ix["group"], ix["system"])
    sys_svcs = collections.defaultdict(set)
    for ix in I:
        sys_svcs[sysk(ix)] |= set(G[ix["case_id"]]["services_seen"])
    jobs = [(ix, G[ix["case_id"]], sys_svcs[sysk(ix)]) for ix in I]
    todo = [j for j in jobs if not os.path.exists(os.path.join(SUMM, j[0]["case_id"] + ".pkl"))]
    print(f"pass 1: {len(todo)} of {len(jobs)} cases to summarize", flush=True)
    with ProcessPoolExecutor(8) as ex:
        for i, _ in enumerate(ex.map(summarize, todo, chunksize=1)):
            if i % 100 == 0:
                print(f"   {i}", flush=True)
    S = {ix["case_id"]: pickle.load(open(os.path.join(SUMM, ix["case_id"] + ".pkl"), "rb")) for ix in I}

    df = collections.defaultdict(collections.Counter); ncase = collections.Counter()
    usual = collections.defaultdict(collections.Counter)
    for ix in I:
        a = S[ix["case_id"]]["agg"]; k = sysk(ix)
        # noise line is per (service, template), not template alone
        df[k].update(set(zip(a.service[a.err & (a.nW > 0)], a.tpl[a.err & (a.nW > 0)]))); ncase[k] += 1
        usual[k].update({sv for sv, v in S[ix["case_id"]]["vol"].items() if v["nW"] > 0})
    by_hash = collections.defaultdict(list)
    for ix in I:
        if S[ix["case_id"]]["nW"]:
            by_hash[(sysk(ix), S[ix["case_id"]]["w_hash"])].append(ix["case_id"])
    x2 = set()
    for cids in by_hash.values():
        if len({tuple(sorted(G[c]["root_entities"])) for c in cids}) > 1:
            x2 |= set(cids)

    table = {}
    for name, s in SETTINGS.items():
        rows = []
        for ix in I:
            cid, k = ix["case_id"], sysk(ix)
            lu = {sv: n / ncase[k] for sv, n in usual[k].items()}
            agg = S[cid]["agg"]
            noisy = {(sv, t) for sv, t in zip(agg.service, agg.tpl) if df[k][(sv, t)] / ncase[k] > s["Q"]}
            tier, info = classify(S[cid], s, noisy, lu)
            if tier != "X1" and cid in x2:
                tier = "X2"
            rows.append(dict(case_id=cid, group=ix["group"], system=ix["system"], tier=tier,
                             root_kind=G[cid]["root_kind"], **info))
        table[name] = rows
    with open(os.path.join(OUT, "tiers_r2.json"), "w", encoding="utf-8") as f:
        json.dump(table, f, ensure_ascii=False)
    for name, rows in table.items():
        c = collections.Counter((r["group"], r["tier"]) for r in rows)
        line = "  ".join(f"{g}:" + "/".join(str(c[(g, t)]) for t in ["A", "B", "X1", "X2", "X3"]) for g in GROUPS)
        tot = collections.Counter(r["tier"] for r in rows)
        sil = sum(r.get("evidence") == "silence" for r in rows)
        print(f"{name:7s} A/B/X1/X2/X3  {line}  | A {tot['A']} (silence {sil}) B {tot['B']} excl {tot['X1']+tot['X2']+tot['X3']}")


if __name__ == "__main__":
    main()
