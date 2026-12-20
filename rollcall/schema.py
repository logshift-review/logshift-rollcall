"""Data layout of an incident as RollCall's layers see it, and a validator.

One incident (one line of data/subset_100.jsonl.gz):

    case_id             str
    source, system      str      benchmark and application
    candidates          [str]    the system's services; a method ranks these
    gold                [str]    root services (used only for scoring, never by RollCall)
    has_reference       bool     a pre-fault reference period with at least one line exists
    minutes             {"window": int, "reference": int}
                                 length of the fault window and of the reference period in minutes;
                                 without a reference period the snapshot is one cell: 1 and 0
    services            {name: {"peer_logging_share": float}}
                                 only without a reference period: share of the system's other
                                 incidents in which the service writes at least one line
    templates           [Template]

    Template:
    service             str      the service that wrote it
    template            str      masked text (Sec. 5.1), stored truncated to 300 characters
    cells               {"window": [int], "reference": [int]}
                                 minutes in which it occurs, relative to the minute of fault start;
                                 these are the non-empty (service, template, minute) cells
    error_cells         {"window": [int], "reference": [int]}
                                 the subset of those minutes that hold an error line (App. A.3)
    peer_share          float or null
                                 only without a reference period, for error templates: share of the
                                 system's other incidents in which this (service, template) is an
                                 error template
    label               {"kind": str, "target": str or null} or null
                                 the cached label of an anomalous template (Sec. 5.2); kind is one of
                                 self, dep, generic, infra, benign; target is set only for dep

There is no field for a line count anywhere: a layer can only ask which cells are non-empty.
"""
from __future__ import annotations

KINDS = {"self", "dep", "generic", "infra", "benign"}
TOP = {"case_id", "source", "system", "candidates", "gold", "has_reference", "minutes", "templates"}
TPL = {"service", "template", "cells", "error_cells"}


def validate(inc: dict) -> None:
    """Raise ValueError if the incident does not follow the layout above."""
    cid = inc.get("case_id", "?")
    miss = TOP - inc.keys()
    if miss:
        raise ValueError(f"{cid}: missing {sorted(miss)}")
    cands = set(inc["candidates"])
    if not set(inc["gold"]) <= cands:
        raise ValueError(f"{cid}: gold not among the candidates")
    if not inc["has_reference"] and inc["minutes"].get("reference", 0) != 0:
        raise ValueError(f"{cid}: reference minutes without a reference period")
    for t in inc["templates"]:
        miss = TPL - t.keys()
        if miss:
            raise ValueError(f"{cid}: template missing {sorted(miss)}")
        if t["service"] not in cands:
            raise ValueError(f"{cid}: template of a non-candidate {t['service']}")
        for part in ("window", "reference"):
            if not set(t["error_cells"][part]) <= set(t["cells"][part]):
                raise ValueError(f"{cid}: error cell outside the template's cells")
        lab = t.get("label")
        if lab is not None:
            if lab["kind"] not in KINDS:
                raise ValueError(f"{cid}: unknown label kind {lab['kind']}")
