# RollCall and LogShift: review release

Material for reviewing the paper "Diagnose the Fault, Not the Logger: Logging-Invariant Root Cause
Analysis from Microservice Logs". It contains RollCall's support layer and decision rule, a fixed
subset of LogShift in the layout these layers read, a script that runs them, and the scripts that
rebuild LogShift from the five public benchmarks; none of it needs API keys or an LLM call. What is
not here is listed at the end.

## Contents

| Path | What it is | Paper |
|-|-|-|
| `rollcall/support.py` | σ: anomalous templates (new, spread) and silence, from non-empty cells | Sec. 5.1 |
| `rollcall/rule.py` | A: mechanisms, score, tie-break, evidence chain | Sec. 5.3, 5.4 |
| `rollcall/schema.py` | Layout of an incident, field by field, and a validator | Sec. 4.1 |
| `docs/IMPLEMENTATION.md` | Which code carries which proposition; the Fig. 1 incident layer by layer | Sec. 4, 5 |
| `data/subset_100.jsonl.gz` | 100 scored incidents, one JSON object per line: cells of every template, cached labels | Sec. 3, 5 |
| `data/example_fig1.json` | The incident of Fig. 1 in the same layout | Fig. 1, 2 |
| `data/manifest.csv` | The 887 scored incidents: source, system, tier | Sec. 3.2 |
| `verify.py` | Runs σ and A on the subset | Sec. 5.3, 6.2, 6.4 |
| `rebuild/` | Rebuilds LogShift from the public benchmarks: conversion, tiers, scored set (`rebuild/README.md`) | Sec. 3, App. A.3 |

## Running

Python 3.9 or later, standard library only.

```
python verify.py                  # top-1 on the subset, weights a = ln 2, b = 2, c = 1.5, d = 1
python verify.py --unit           # all four weights set to 1
python verify.py --sensitivity    # each weight halved and doubled in turn
python verify.py --ablation       # each scoring term removed in turn
python verify.py --props          # checks of Props. 4.5 and 4.6 on every subset incident
python verify.py --show <id>      # anomalous templates, silence, scores, evidence chain
python verify.py --example        # the same for the incident of Fig. 1
```

## The subset

The 100 incidents are the scored incidents with the smallest SHA-1 of `review-subset:<case_id>`,
a fixed choice that does not depend on any result. Each incident lists, for every template of every
candidate, the minutes in which it occurs and the minutes that hold an error line; there are no line
counts (`rollcall/schema.py`). Templates are masked as in Sec. 5.1 and stored truncated to 300
characters. Anomalous templates carry their cached Grok 4.6 label (`self`, `dep` with a target,
`generic`, `infra` or `benign`); labels are stored under (system, service, template), so the same
template always carries the same label (Sec. 5.2). Stack-frame lines ("at pkg.Class.method(...)",
"... N more") are kept in the data but dropped by σ (Sec. 5.1), so they carry no label. Without a
reference period (Cloud-OpsBench), each incident also carries, for its error templates and its
candidates, the share of the system's other incidents in which they occur, which is all σ needs
from those incidents (Sec. 4.2).

Given these files σ and A are deterministic; `verify.py` recomputes the anomalous templates and the
silent services from the cells and raises an error if an anomalous template has no stored label.

## Expected output

| Command | Result on the subset |
|-|-|
| `python verify.py` | 76 of 100 correct; 29 incidents tied on score, the root among the tied in 20; 73.75 expected with a random tie-break |
| `python verify.py --unit` | 78 of 100 |
| `python verify.py --ablation` | without the blamer, silence, self or victim term: 52, 73, 71, 75 |
| `python verify.py --props` | 0 changes for Prop. 4.5 and 0 for Prop. 4.6 |

The subset is a sample of 100 of the 887 scored incidents, so its numbers differ from the full-set
numbers of the paper by sampling (76 of 100 here, 688 of 887 in Table 3).

## Data sources

The subset is derived from five public benchmarks: RCAEval, Cloud-OpsBench, AIOps2025, RCA100 and
OpenRCA (Sec. 3.1 cites each). Data derived from a benchmark remain under that benchmark's license:
MIT for RCAEval and Cloud-OpsBench, CC BY-NC 4.0 for AIOps2025, CC BY-NC-SA 4.0 for RCA100, and the
terms of its repository for OpenRCA. `rebuild/README.md` lists the versions used.

## Released on acceptance

The labeler and its full cache; the parser that turns raw lines into the cells of `data/` (it applies
the masking and error-line rule of `rebuild/tier_r2.py` and keeps service names, Sec. 5.1); the
stress suite of App. A.2; the baseline implementations; and the human audit of App. A.6.

## License

The code and our own material are for review of this submission only; see `LICENSE_REVIEW`. Data
derived from the public benchmarks keep their licenses (see Data sources).
