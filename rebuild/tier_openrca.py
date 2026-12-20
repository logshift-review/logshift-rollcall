"""Apply the tier rules of tier_r2.py (main setting) to the OpenRCA group, with rule code and
parameters unchanged; only the group list differs. Writes <output>/tiers_r2_openrca_main.jsonl.
Run after tier_r2.py: LOGSHIFT_OUT=<output> python tier_openrca.py
"""
import collections, json, os, pickle
from concurrent.futures import ProcessPoolExecutor

import tier_r2 as r2

OUT, SUMM = r2.OUT, r2.SUMM


def main():
    os.makedirs(SUMM, exist_ok=True)
    I = r2.load("index_openrca.jsonl"); G = {x["case_id"]: x for x in r2.load("gold_openrca.jsonl")}
    sysk = lambda ix: (ix["group"], ix["system"])
    sys_svcs = collections.defaultdict(set)
    for ix in I:
        sys_svcs[sysk(ix)] |= set(G[ix["case_id"]]["services_seen"])
    jobs = [(ix, G[ix["case_id"]], sys_svcs[sysk(ix)]) for ix in I]
    with ProcessPoolExecutor(8) as ex:
        list(ex.map(r2.summarize, [j for j in jobs if not os.path.exists(os.path.join(SUMM, j[0]["case_id"] + ".pkl"))], chunksize=1))
    S = {ix["case_id"]: pickle.load(open(os.path.join(SUMM, ix["case_id"] + ".pkl"), "rb")) for ix in I}
    df = collections.defaultdict(collections.Counter); ncase = collections.Counter(); usual = collections.defaultdict(collections.Counter)
    for ix in I:
        a = S[ix["case_id"]]["agg"]; k = sysk(ix)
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
    s = r2.SETTINGS["main"]; rows = []
    for ix in I:
        cid, k = ix["case_id"], sysk(ix)
        lu = {sv: n / ncase[k] for sv, n in usual[k].items()}
        agg = S[cid]["agg"]
        noisy = {(sv, t) for sv, t in zip(agg.service, agg.tpl) if df[k][(sv, t)] / ncase[k] > s["Q"]}
        tier, info = r2.classify(S[cid], s, noisy, lu)
        if tier != "X1" and cid in x2:
            tier = "X2"
        rows.append(dict(case_id=cid, group=ix["group"], system=ix["system"], tier=tier, root_kind=G[cid]["root_kind"], **info))
    with open(os.path.join(OUT, "tiers_r2_openrca_main.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    c = collections.Counter((r["system"], r["root_kind"], r["tier"]) for r in rows)
    for k in sorted(c):
        print(k, c[k])
    print("total", collections.Counter(r["tier"] for r in rows))


if __name__ == "__main__":
    main()
