"""First version of the tier rules. tier_r2.py, the version used in the paper (App. A.3), revises it
and reuses its masking, name patterns and anomaly test; running this file is not part of the rebuild.

Zero LLM calls; never reads any method output.
Pass 1 (parallel, slow): per case, reduce logs to a table of
    (service, template, is_error, n_in_W, n_in_B, mention lines per root name)
Pass 2 (fast): apply the rules under the main setting and 8 sensitivity settings.
Run: LOGSHIFT_OUT=<output> python tier_v2.py      (pass 1 is cached in <output>/summ/)
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import pickle
import re
import sys
from concurrent.futures import ProcessPoolExecutor

import pandas as pd
pd.set_option("compute.use_numexpr", False)  # numexpr returns wrong results intermittently on >1M-row comparisons

OUT = os.environ["LOGSHIFT_OUT"]
SUMM = os.path.join(OUT, "summ")
GROUPS = ["rcaeval", "cloudops", "rca100", "aiops2025"]
BASELINE_MIN = 15

# error lexicon (case-insensitive)
ERR = re.compile(
    r"error|exception|fail|refused|timeout|timed out|unavailable|\b50[0234]\b|reset by peer|broken pipe|"
    r"cannot|unable|denied|circuit|retry|no healthy upstream|deadline|panic|fatal|\boom\b|killed|crash|"
    r"unhealthy|back-?off", re.I)

# template masking, applied in this order
MASKS = [  # quoted text is kept; only variable parts inside it are masked
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<UUID>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b(?:0x)?[0-9a-f]*\d[0-9a-f]*[a-f][0-9a-f]*\b|\b(?:0x)?[0-9a-f]*[a-f][0-9a-f]*\d[0-9a-f]*\b", re.I), "<HEX>"),
    (re.compile(r"\b(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{6,}\b"), "<ID>"),
    (re.compile(r"\d+(?:\.\d+)?"), "<N>"),
]
B = r"(?<![A-Za-z0-9_\-])"   # name boundary excludes letters, digits, _ and -
E = r"(?![A-Za-z0-9_\-])"


def load(name: str) -> list[dict]:
    return [json.loads(l) for l in open(os.path.join(OUT, name), encoding="utf-8")]


def mask(s: pd.Series) -> pd.Series:
    for p, r in MASKS:
        s = s.str.replace(p, r, regex=True)
    return s


def short_name(s: str) -> str:
    x = s[3:] if s.startswith("ts-") else s
    for suf in ("-service", "service"):
        if x.endswith(suf) and len(x) > len(suf):
            x = x[: -len(suf)]
            break
    return x


def name_patterns(gold: dict, system_services: set[str]) -> dict[str, re.Pattern]:
    """One regex per root entity: full names always, short name only if >=4 chars and unique in system."""
    names = set(gold["root_entities"]) | set(gold["gold_services"])
    others = system_services - set(gold["gold_services"])
    other_names = others | {short_name(o) for o in others}
    pats = {}
    for n in sorted(names):          # sorted, so the pattern order does not depend on set order
        alts = {n}
        sn = short_name(n)
        if sn != n and len(sn) >= 4 and sn not in other_names:
            alts.add(sn)
        pats[n] = re.compile(B + "(?:" + "|".join(re.escape(a) for a in sorted(alts, key=len, reverse=True)) + ")" + E, re.I)
    return pats
def summarize(args) -> str:
    """Pass 1 for one case. Writes summ/<cid>.pkl and returns cid."""
    ix, gold, system_services = args
    cid = ix["case_id"]
    path = os.path.join(SUMM, cid + ".pkl")
    if os.path.exists(path):
        return cid
    L = pd.read_parquet(os.path.join(OUT, "logs", cid + ".parquet"))
    if ix["fault_start"] is None:                       # Cloud-OpsBench: whole snapshot is W, no B
        inW = pd.Series(True, index=L.index); inB = ~inW
        durW = durB = None
    else:
        t0, t1 = ix["fault_start"], ix["fault_end"]
        b0 = max(ix["log_start"], t0 - BASELINE_MIN * 60) if ix["group"] != "rcaeval" else ix["log_start"]
        inW = (L.ts >= t0) & (L.ts <= t1); inB = (L.ts >= b0) & (L.ts < t0)
        durW, durB = max(t1 - t0, 1.0), max(t0 - b0, 0.0)
    L = L[inW | inB].assign(W=inW[inW | inB])
    # mask each distinct message once
    uniq = pd.Series(L.message.unique())
    tpl_of = dict(zip(uniq, mask(uniq).str.slice(0, 300)))
    err_of = dict(zip(uniq, uniq.str.contains(ERR, na=False)))
    L = L.assign(tpl=L.message.map(tpl_of), err=L.message.map(err_of))

    # self services: gold services, plus streams/services named after a node / db root
    services = set(L.service.unique())
    self_svcs = set(gold["gold_services"]) & services
    if gold["root_kind"] not in ("service", "pod"):
        for e in gold["root_entities"]:
            el = e.lower()
            self_svcs |= {s for s in services if el in s.lower()}
            self_svcs |= set(L.service[L.stream.astype(str).str.lower().str.contains(re.escape(el))].unique())

    agg = (L.groupby(["service", "tpl", "err"], observed=True)
             .agg(nW=("W", "sum"), nB=("W", lambda w: int((~w).sum()))).reset_index())
    # mentions: other services' error lines in W that name a root entity
    pats = name_patterns(gold, system_services)
    E_ = L[L.W & L.err & ~L.service.isin(self_svcs)]
    ment = {}
    for ent, p in pats.items():
        hit = E_[E_.message.str.contains(p, na=False)]
        if len(hit):
            ment[ent] = hit.groupby(["service", "tpl"]).size().to_dict()
    w_set = sorted(set(zip(L.service[L.W], L.tpl[L.W])))
    res = dict(case_id=cid, agg=agg, ment=ment, self_svcs=sorted(self_svcs), durW=durW, durB=durB,
               nW=int(L.W.sum()), nB=int((~L.W).sum()),
               w_hash=hashlib.sha1(json.dumps(w_set).encode()).hexdigest())
    with open(path + ".tmp", "wb") as f:
        pickle.dump(res, f)
    os.replace(path + ".tmp", path)
    return cid
MAIN = dict(R=2.0, M=3, K=3, Q=0.5)
SETTINGS = {"main": MAIN}
for k, vals in dict(R=[1.5, 3.0], M=[1, 5], K=[1, 5], Q=[0.3, 0.7]).items():
    for v in vals:
        SETTINGS[f"{k}={v}"] = {**MAIN, k: v}


def anomalous(agg: pd.DataFrame, s: dict, has_b: bool, common_tpl: set[str]) -> pd.Series:
    """Boolean mask over error rows of agg that count as anomalous in W."""
    e = agg.err & (agg.nW > 0)
    if has_b:
        rW = agg.nW / s["durW"]; rB = agg.nB / s["durB"]
        new = agg.nB == 0                                           # template unseen in B (for this service)
        up = (rW >= s["R"] * rB) & (agg.nW >= s["M"])
        return e & (new | up)
    return e & ~agg.tpl.isin(common_tpl)


def classify(ix, gold, summ, s, common_tpl) -> tuple[str, dict]:
    if summ["nW"] == 0:
        return "X1", {}
    agg = summ["agg"]
    has_b = summ["durB"] is not None and summ["durB"] > 0 and summ["nB"] > 0
    st = dict(summ, durW=summ["durW"], durB=summ["durB"], R=s["R"], M=s["M"])
    an = agg[anomalous(agg, st, has_b, common_tpl)]
    self_svcs = set(summ["self_svcs"])
    per_svc = an.groupby("service").nW.sum()
    root_n = int(per_svc[per_svc.index.isin(self_svcs)].sum())
    other = per_svc[~per_svc.index.isin(self_svcs)]
    trap = float(other.max() / root_n) if len(other) and root_n else (float("inf") if len(other) else 0.0)
    keys = set(zip(an.service, an.tpl))
    ment_n = 0; ment_by = collections.Counter()
    for ent, d in summ["ment"].items():
        for (svc, tpl), n in d.items():
            if (svc, tpl) in keys:
                ment_n += n; ment_by[svc] += n
    info = dict(root_anom=root_n, mention_lines=ment_n, mentioners=dict(ment_by.most_common(5)),
                trap=round(trap, 2) if trap != float("inf") else "inf", has_baseline=has_b)
    if root_n >= 1:
        return "A", info
    if ment_n >= s["K"]:
        return "B", info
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

    # no-baseline noise line: fraction of same-system cases whose W contains the error template
    df = collections.defaultdict(collections.Counter); ncase = collections.Counter()
    for ix in I:
        a = S[ix["case_id"]]["agg"]
        df[sysk(ix)].update(set(a.tpl[a.err & (a.nW > 0)])); ncase[sysk(ix)] += 1
    # X2: identical W content within a system, different roots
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
        common = {k: {t for t, n in c.items() if n / ncase[k] > s["Q"]} for k, c in df.items()}
        rows = []
        for ix in I:
            cid = ix["case_id"]
            tier, info = classify(ix, G[cid], S[cid], s, common[sysk(ix)])
            if tier != "X1" and cid in x2:
                tier = "X2"
            rows.append(dict(case_id=cid, group=ix["group"], system=ix["system"], tier=tier,
                             root_kind=G[cid]["root_kind"], **info))
        table[name] = rows
    with open(os.path.join(OUT, "tiers.json"), "w", encoding="utf-8") as f:
        json.dump(table, f, ensure_ascii=False)
    # report
    for name, rows in table.items():
        c = collections.Counter((r["group"], r["tier"]) for r in rows)
        line = "  ".join(f"{g}:" + "/".join(str(c[(g, t)]) for t in ["A", "B", "X1", "X2", "X3"]) for g in GROUPS)
        tot = collections.Counter(r["tier"] for r in rows)
        print(f"{name:7s} A/B/X1/X2/X3  {line}  | total A {tot['A']} B {tot['B']} excl {tot['X1']+tot['X2']+tot['X3']}")


if __name__ == "__main__":
    main()
