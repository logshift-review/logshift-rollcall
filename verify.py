"""Run RollCall's support layer and rule on the review subset. No LLM call, no network access.

    python verify.py                  accuracy on the subset, weights a=ln2, b=2, c=1.5, d=1
    python verify.py --unit           the same with all four weights set to 1
    python verify.py --sensitivity    each weight halved and doubled in turn
    python verify.py --ablation       each scoring term removed in turn (blamers, silence, self, victim)
    python verify.py --props          checks of Props. 4.5 and 4.6 on every incident of the subset
    python verify.py --show <id>      anomalous templates, silence, ranking and evidence chain of one incident
    python verify.py --example        the same for the incident of Fig. 1 (data/example_fig1.json)

Each incident in data/subset_100.jsonl.gz holds its non-empty (service, template, minute) cells and
the cached labels of its templates (see rollcall/schema.py), so sigma and A run as is; L is a lookup.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import json
import os

from rollcall import rule, schema, support

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data", "subset_100.jsonl.gz")
if not os.path.exists(DATA):
    DATA = DATA[:-3]                 # an uncompressed copy works as well
EXAMPLE = os.path.join(HERE, "data", "example_fig1.json")


def load(path: str = DATA) -> list[dict]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        incs = [json.loads(line) for line in f if line.strip()]
    for inc in incs:
        schema.validate(inc)
    return incs


def evaluate(incidents: list[dict], w: dict, ablate: tuple = ()) -> dict:
    n = correct = ties = root_in_tie = 0
    expected = 0.0
    by_source: dict[str, list[int]] = {}
    for inc in incidents:
        x = support.adjudication_input(inc)
        gold = set(inc["gold"])
        hit = rule.rank(x, w, ablate)[0] in gold
        n += 1
        correct += hit
        tied = rule.tied_at_top(x, w)
        if len(tied) > 1:
            ties += 1
            root_in_tie += bool(set(tied) & gold)
        expected += rule.expected_top1(x, gold, w, ablate)
        s = by_source.setdefault(inc["source"], [0, 0])
        s[0] += 1
        s[1] += hit
    return dict(n=n, correct=correct, ties=ties, root_in_tie=root_in_tie, expected=expected,
                by_source=by_source)


def show(inc: dict, w: dict) -> None:
    x = support.adjudication_input(inc)
    out = dict(case_id=inc["case_id"], system=inc["system"], has_reference=inc["has_reference"],
               anomalous=[dict(service=t["service"], kind=t["kind"], target=t["target"],
                               template=t["template"]) for t in x["templates"]],
               silent_candidates=x["silent"], scores={h: round(s, 3) for h, s in rule.scores(x, w).items()})
    out.update(rule.evidence_chain(x, w))
    out["gold"] = inc["gold"]
    print(json.dumps(out, indent=2, ensure_ascii=False))


def check_props(incidents: list[dict]) -> None:
    """Prop. 4.5: a non-top candidate d writes extra benign lines in every window minute; the top
    candidate must not change. Prop. 4.6: every evidence template gets a reworded copy with the same
    label and the same cells; the ranking must not change."""
    v45 = v46 = n45 = 0
    for inc in incidents:
        x = support.adjudication_input(inc)
        top = rule.rank(x)[0]
        r0 = rule.rank(x)
        win = list(range(inc["minutes"]["window"])) if inc["has_reference"] else [0]
        for d in inc["candidates"]:
            if d == top:
                continue
            y = copy.deepcopy(inc)
            y["templates"].append(dict(service=d, template="health check ok",
                                       cells={"window": win, "reference": []},
                                       error_cells={"window": [], "reference": []},
                                       peer_share=None, label=dict(kind="benign", target=None)))
            n45 += 1
            v45 += rule.rank(support.adjudication_input(y))[0] != top
        y = copy.deepcopy(inc)
        for t in support.templates(y):
            lab = t.get("label")
            if lab and lab["kind"] != "benign" and support.is_anomalous(t, y):
                t2 = copy.deepcopy(t)
                t2["template"] = t["template"] + " [ctx=req]"
                y["templates"].append(t2)
        v46 += rule.rank(support.adjudication_input(y)) != r0
    print(f"Prop. 4.5  benign replay on {n45} (incident, bystander) pairs: top changed {v45} times")
    print(f"Prop. 4.6  rewording of every evidence template in {len(incidents)} incidents: "
          f"ranking changed {v46} times")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--unit", action="store_true", help="all four weights set to 1")
    ap.add_argument("--sensitivity", action="store_true", help="halve and double each weight")
    ap.add_argument("--ablation", action="store_true", help="remove each scoring term in turn")
    ap.add_argument("--props", action="store_true", help="check Props. 4.5 and 4.6")
    ap.add_argument("--show", metavar="CASE_ID", help="details of one incident")
    ap.add_argument("--example", action="store_true", help="details of the Fig. 1 incident")
    ap.add_argument("--data", default=DATA)
    a = ap.parse_args()
    w = rule.UNIT_WEIGHTS if a.unit else rule.WEIGHTS

    if a.example:
        with open(EXAMPLE, encoding="utf-8") as f:
            inc = json.load(f)
        schema.validate(inc)
        show(inc, w)
        return
    incidents = load(a.data)
    if a.show:
        inc = next((i for i in incidents if i["case_id"] == a.show), None)
        if inc is None:
            raise SystemExit(f"{a.show} is not in the subset")
        show(inc, w)
        return
    if a.props:
        check_props(incidents)
        return
    if a.sensitivity:
        base = evaluate(incidents, rule.WEIGHTS)["correct"]
        print(f"top-1 correct with a=ln2, b=2, c=1.5, d=1: {base} / {len(incidents)}")
        for k in "abcd":
            for f in (0.5, 2.0):
                w2 = dict(rule.WEIGHTS)
                w2[k] *= f
                c = evaluate(incidents, w2)["correct"]
                print(f"  {k} x {f:<3}  {c} / {len(incidents)}  ({c - base:+d})")
        c = evaluate(incidents, rule.UNIT_WEIGHTS)["correct"]
        print(f"  all = 1   {c} / {len(incidents)}  ({c - base:+d})")
        return
    if a.ablation:
        base = evaluate(incidents, w)["correct"]
        print(f"top-1 correct with all terms: {base} / {len(incidents)}")
        for t in rule.TERMS:
            c = evaluate(incidents, w, (t,))["correct"]
            print(f"  without the {t:8s} term  {c} / {len(incidents)}  ({c - base:+d})")
        return

    r = evaluate(incidents, w)
    name = "unit weights" if a.unit else "weights a=ln2, b=2, c=1.5, d=1"
    print(f"RollCall ({name}) on {r['n']} incidents")
    print(f"  top-1 correct      {r['correct']} / {r['n']}")
    print(f"  tied on score      {r['ties']} (root among the tied in {r['root_in_tie']})")
    print(f"  random tie-break   {r['expected']:.2f} expected correct (name hash replaced by a random choice)")
    for src, (m, h) in sorted(r["by_source"].items()):
        print(f"  {src:15s} {h} / {m}")


if __name__ == "__main__":
    main()
