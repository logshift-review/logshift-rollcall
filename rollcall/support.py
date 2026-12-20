"""RollCall, support layer sigma (Sec. 5.1 of the paper): what changed.

Input: one incident as a set of non-empty (service, template, minute) cells, see schema.py. The
input has no line counts at all, so nothing below can read one (Prop. 4.1). Parsing raw lines into
templates happens before this module and is not part of the review release (it applies the masking
and error-line rule of rebuild/tier_r2.py and keeps service names); this module starts from the
masked templates and their cells.

Output: the anomalous templates and the silent candidates, which the label layer L and the rule A
(rule.py) consume.

With a reference period
    a template of service s is an error template in the window if one of its window cells holds an
    error line. It is anomalous if it is
      new:     no reference cell of it holds an error line, or
      spread:  (window minutes it occupies / window minutes) >= 2 x (reference minutes it occupies /
               reference minutes).
    A candidate is silent if it occupies at least 3 reference minutes and the share of window minutes
    it occupies fell to at most 1/5 of its share of reference minutes.

Without a reference period (Cloud-OpsBench, one snapshot after the fault)
    the snapshot is a single window cell. An error template is anomalous unless the same (service,
    template) is an error template in more than half of the system's other incidents (peer_share).
    A candidate is silent if it writes no line but logs in more than half of the system's other
    incidents (peer_logging_share). Both shares count presence per incident, not lines.
"""
from __future__ import annotations

import math
import re

SPREAD = 2.0           # spread: window share of minutes >= SPREAD x reference share
SILENT_MIN_REF = 3     # silence needs the service in at least this many reference minutes
SILENT_DROP = math.log(5)   # share of minutes fell to at most 1/5
PEER_MAJORITY = 0.5    # "more than half of the system's other incidents"

# Stack-frame lines ("at pkg.Class.method(...)", "... N more") are pieces of one exception, not
# separate evidence. A frame may follow a masked timestamp and carry a jar suffix after the ")".
STACK_FRAME = re.compile(r"^(?:<N>|[-:.,+TZ\s])*"
                         r"(?:at\s+[\w$<>/\-]+(?:\.[\w$<>/\-]+)+\(.*$|\.\.\.\s*(?:<N>|\d+)\s+more\s*$)")


def is_stack_frame(template: str) -> bool:
    return bool(STACK_FRAME.match(template))


def templates(incident: dict) -> list[dict]:
    """The templates of the incident, stack-frame lines dropped."""
    return [t for t in incident["templates"] if not is_stack_frame(t["template"])]


def service_cells(incident: dict) -> dict[str, dict[str, set[int]]]:
    """Minutes each candidate occupies, window and reference: the union of its templates' cells."""
    out = {h: {"window": set(), "reference": set()} for h in incident["candidates"]}
    for t in templates(incident):
        if t["service"] in out:
            out[t["service"]]["window"].update(t["cells"]["window"])
            out[t["service"]]["reference"].update(t["cells"]["reference"])
    return out


def is_anomalous(t: dict, incident: dict) -> bool:
    err_w = t["error_cells"]["window"]
    if not err_w:
        return False                       # not an error template in the window
    if not incident["has_reference"]:
        return (t.get("peer_share") or 0.0) <= PEER_MAJORITY
    if not t["error_cells"]["reference"]:
        return True                        # new
    m_w = incident["minutes"]["window"]
    m_r = max(incident["minutes"]["reference"], 1)
    return len(t["cells"]["window"]) / m_w >= SPREAD * (len(t["cells"]["reference"]) / m_r)   # spread


def anomalous(incident: dict) -> list[dict]:
    """The anomalous templates of the incident (Sec. 5.1)."""
    return [t for t in templates(incident) if is_anomalous(t, incident)]


def silent(incident: dict) -> list[str]:
    """The silent candidates (Sec. 5.1)."""
    cells = service_cells(incident)
    out = []
    for h in incident["candidates"]:
        c = cells[h]
        if incident["has_reference"]:
            if len(c["reference"]) < SILENT_MIN_REF:
                continue
            share_r = len(c["reference"]) / max(incident["minutes"]["reference"], 1)
            share_w = len(c["window"]) / max(incident["minutes"]["window"], 1)
            # log of the fall in share; a fall to zero is capped at 1000x so the log stays finite
            if math.log(share_r / max(share_w, share_r / 1000)) >= SILENT_DROP:
                out.append(h)
        else:
            share = (incident.get("services", {}).get(h, {}).get("peer_logging_share") or 0.0)
            if not c["window"] and share > PEER_MAJORITY:
                out.append(h)
    return out


def adjudication_input(incident: dict) -> dict:
    """What the rule sees: candidates, silent candidates, and the labeled anomalous templates.

    Labels are looked up, never computed here: each template carries the label stored in the cache
    under its (system, service, template) key (Sec. 5.2). An anomalous template without a label is
    an error in the data, not something to guess.
    """
    labeled = []
    for t in anomalous(incident):
        lab = t.get("label")
        if lab is None:
            raise ValueError(f"{incident['case_id']}: anomalous template without a label: "
                             f"{t['service']}: {t['template'][:80]}")
        labeled.append(dict(service=t["service"], template=t["template"], kind=lab["kind"],
                            target=lab.get("target") if lab["kind"] == "dep" else None))
    return dict(case_id=incident["case_id"], candidates=list(incident["candidates"]),
                silent=silent(incident), templates=labeled)
