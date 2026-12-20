"""RollCall, adjudication layer A (Sec. 5.3 of the paper).

The input is one incident after the support and label layers (sigma and L in Sec. 4.4):

    candidates   the system's candidate services
    silent       the candidates that are silent (Sec. 5.1)
    templates    the anomalous templates of the incident, each a dict
                 {service, template, kind, target}, kind in {self, dep, generic, infra, benign},
                 target set only for dep (a candidate name, or None if the line names none)

The rule scores every candidate h by how much of the evidence it explains:

    score(h) = a Self(h) + b |Blamers(h)| + c Silent(h) - d (1 - Self(h)) |Blamed(h)|

Evidence is counted per mechanism, a (service, kind, target) triple, not per template: a failure
written in several phrasings, or split into several lines, is one mechanism (Prop. 4.6).
Generic and infra mechanisms have weight zero in the score; benign templates are not evidence.

Ties are broken in a fixed order that never looks at counts: more distinct mechanisms first, then
any evidence at all (a mechanism of its own, a blamer, or silence), then a fixed SHA-1 hash of the
service name. Every term depends only on the candidate's own evidence, the evidence that names it,
and its silence, and silence never lowers a key, so the rule is evidence-monotone (Def. 4.4).

The weights were set by hand, by the strength of each kind of evidence: being blamed by another
service is independent corroboration (b), silence can also be passive (c), and a self report is
weakest because victims report their own symptoms too (a). verify.py --unit reports the result
with all four weights set to 1.
"""
from __future__ import annotations

import collections
import hashlib
import math

WEIGHTS = {"a": math.log(2), "b": 2.0, "c": 1.5, "d": 1.0}
UNIT_WEIGHTS = {"a": 1.0, "b": 1.0, "c": 1.0, "d": 1.0}
EVIDENCE_KINDS = ("self", "dep", "generic", "infra")


def mechanisms(incident: dict) -> set[tuple[str, str, str | None]]:
    """The (service, kind, target) mechanisms of an incident. Benign templates are not evidence."""
    mech = set()
    for t in incident["templates"]:
        if t["kind"] in EVIDENCE_KINDS:
            mech.add((t["service"], t["kind"], t.get("target") if t["kind"] == "dep" else None))
    return mech


def evidence(incident: dict) -> dict:
    """Per-candidate evidence terms, read off the mechanisms and the silence flags."""
    silent = set(incident["silent"])
    self_ = set()
    blamers = collections.defaultdict(set)   # h -> services with a dep -> h mechanism
    blamed = collections.defaultdict(set)    # s -> services that s's own dep mechanisms blame
    n_mech = collections.Counter()
    for s, kind, target in mechanisms(incident):
        n_mech[s] += 1
        if kind == "self":
            self_.add(s)
        elif kind == "dep" and target and target != s:
            blamers[target].add(s)
            blamed[s].add(target)
    return dict(self=self_, blamers=blamers, blamed=blamed, silent=silent, n_mech=n_mech)


# Ablation: removing a term drops it from the score and, for blamers and silence, from the
# "any evidence" tie-break key as well, so that the removed evidence plays no part in the decision.
TERMS = ("blamers", "silent", "self", "victim")


def scores(incident: dict, w: dict = WEIGHTS, ablate: tuple = ()) -> dict[str, float]:
    E = evidence(incident)
    out = {}
    for h in incident["candidates"]:
        is_self = h in E["self"]
        out[h] = ((0 if "self" in ablate else w["a"] * is_self)
                  + (0 if "blamers" in ablate else w["b"] * len(E["blamers"][h]))
                  + (0 if "silent" in ablate else w["c"] * (h in E["silent"]))
                  - (0 if "victim" in ablate else w["d"] * (not is_self) * len(E["blamed"][h])))
    return out


def _keys(incident: dict, w: dict, ablate: tuple = ()) -> dict[str, tuple]:
    E = evidence(incident)
    sc = scores(incident, w, ablate)
    keys = {}
    for h in incident["candidates"]:
        any_evidence = bool(E["n_mech"][h]
                            or ("blamers" not in ablate and E["blamers"][h])
                            or ("silent" not in ablate and h in E["silent"]))
        keys[h] = (-round(sc[h], 6), -E["n_mech"][h], -int(any_evidence),
                   hashlib.sha1(h.encode("utf-8")).hexdigest())
    return keys


def rank(incident: dict, w: dict = WEIGHTS, ablate: tuple = ()) -> list[str]:
    """The full ranking of the candidates, best first. Deterministic given the labels."""
    keys = _keys(incident, w, ablate)
    return sorted(incident["candidates"], key=keys.get)


def tied_at_top(incident: dict, w: dict = WEIGHTS) -> list[str]:
    """Candidates that share the top score (before any tie-break), best first."""
    r = rank(incident, w)
    sc = scores(incident, w)
    top = round(sc[r[0]], 6)
    return [h for h in r if round(sc[h], 6) == top]


def tied_at_hash(incident: dict, w: dict = WEIGHTS, ablate: tuple = ()) -> list[str]:
    """Candidates that only the last tie-break, the name hash, separates from the top (Sec. 6.4)."""
    keys = _keys(incident, w, ablate)
    best = min(k[:3] for k in keys.values())
    return sorted((h for h, k in keys.items() if k[:3] == best), key=keys.get)


def expected_top1(incident: dict, gold: set[str], w: dict = WEIGHTS, ablate: tuple = ()) -> float:
    """Expected top-1 correctness if the name hash were replaced by a uniform random choice among
    the candidates it separates (Sec. 6.4)."""
    tied = tied_at_hash(incident, w, ablate)
    return len(set(tied) & gold) / len(tied)


def evidence_chain(incident: dict, w: dict = WEIGHTS) -> dict:
    """The output of Sec. 5.4 for the top candidate: its mechanisms with one example template each,
    the services that blame it, its silence flag and the candidates tied with it."""
    r = rank(incident, w)
    top = r[0]
    E = evidence(incident)
    examples = {}
    for t in incident["templates"]:
        if t["kind"] not in EVIDENCE_KINDS:
            continue
        m = (t["service"], t["kind"], t.get("target") if t["kind"] == "dep" else None)
        examples.setdefault(m, t["template"])
    own = [dict(kind=k, target=tg, example=examples[(s, k, tg)])
           for (s, k, tg) in sorted(mechanisms(incident), key=str) if s == top]
    blame = [dict(kind="dep", by=s, example=examples[(s, "dep", top)]) for s in sorted(E["blamers"][top])]
    return dict(top=top, ranking=r, mechanisms=own + blame, silent=top in E["silent"],
                tied_with=[h for h in tied_at_top(incident, w) if h != top])
