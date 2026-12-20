# How the propositions are implemented

RollCall is D = A ∘ L ∘ σ (Sec. 4.4). This file maps each guarantee of Sec. 4 to the code that
carries it, then walks one incident through the three layers.

## Data flow

| Layer | Input | Output | Where |
|-|-|-|-|
| parsing (before σ) | raw lines (time, service, message) | masked templates; for each, the minutes it occupies and the minutes that hold an error line | not in this release; it applies the masking and error-line rule of `rebuild/tier_r2.py` and keeps service names (Sec. 5.1) |
| σ, support | non-empty (service, template, minute) cells | anomalous templates; silent candidates | `rollcall/support.py` |
| L, labels | (system, service, template) | one of self, dep→x, generic, infra, benign | cache lookup; labels ship in `data/` (Sec. 5.2, App. A.4) |
| A, rule | labeled anomalous templates, silent candidates | ranking, evidence chain | `rollcall/rule.py` |

The layout of an incident is documented field by field in `rollcall/schema.py`. It has no field for a
line count: the parser keeps, per (service, template), the set of minutes it occupies, and nothing
else about volume reaches σ.

## Propositions and code

| Guarantee | What makes it hold | Code |
|-|-|-|
| Prop. 4.1, invariance to every per-cell change of volume | σ receives only sets of minutes; every quantity it computes (new, spread, silence, peer presence) is a function of those sets | `support.is_anomalous`, `support.silent`; `schema.py` has no count field |
| Prop. 4.3 (1), separation | L is a lookup keyed by (system, service, template), A is a pure function; neither sees anything but σ's output | `support.adjudication_input` raises on an anomalous template without a stored label instead of labeling it |
| Def. 4.4, evidence-monotone | each key term depends only on h's own mechanisms, the services whose dep mechanisms name h, and h's silence; c > 0 and the tie-break "any evidence" counts silence, so silence never lowers a key | `rule.evidence`, `rule._keys` |
| Prop. 4.5, benign replay | benign templates are not in `EVIDENCE_KINDS`, so they create no mechanism; extra lines of d can only end d's silence | `rule.mechanisms`; checked by `verify.py --props` |
| Prop. 4.6, rewording and splitting | evidence is the set of (service, kind, target) triples, so a reworded or split template with the same label adds nothing | `rule.mechanisms` returns a set; checked by `verify.py --props` |
| Prop. 4.7, thinning | the decision depends only on which cells are non-empty, so it can change only if a decisive cell loses all its lines | follows from Prop. 4.1; not simulated here, since the subset has no lines to drop |

`python verify.py --props` runs two checks on every subset incident: every non-top candidate in turn
writes an extra benign template in every window minute (Prop. 4.5: the top must not change), and every
evidence template gets a reworded copy with the same label and cells (Prop. 4.6: the ranking must not
change).

## The incident of Fig. 1, layer by layer

`data/example_fig1.json` holds the incident of Fig. 1 in the layout above, reduced to the templates
that matter and with illustrative minute indices (window 0 to 9, reference −15 to −1).
`python verify.py --example` prints every step.

1. Parsing. A frontend line such as
   `request error: failed to get product #"OLJCESPC7Z": rpc error: code = Unavailable desc = connection error`
   becomes the template
   `request error: failed to get product #"<ID>": rpc error: code = Unavailable desc = connection error`,
   with error cells in window minutes 2 to 9. Whether that minute held one line or forty is not stored.
2. σ. The template has no error cell before the fault, so it is new, hence anomalous. The same holds
   for frontend's "failed to complete the order" and checkoutservice's "context deadline exceeded".
   cartservice's request logs fill every minute before and during the fault, so they are not
   anomalous however many lines they hold. productcatalogservice writes no line in either period, so
   it occupies fewer than 3 reference minutes and is not silent.
3. L. The three anomalous templates carry their cached labels: frontend dep→checkoutservice,
   frontend dep→productcatalogservice, checkoutservice dep with no target (the line does not say
   which callee timed out).
4. A. Mechanisms: (frontend, dep, checkoutservice), (frontend, dep, productcatalogservice),
   (checkoutservice, dep, None). checkoutservice and productcatalogservice each have one blamer and
   score b = 2; frontend blames two services without a self template and scores −2. The two roots tie
   on the score; checkoutservice has one distinct mechanism and productcatalogservice none, so
   checkoutservice is ranked first, with productcatalogservice reported as tied.

Replaying recommendationservice's request logs at 30× fills cells that are already full and, where
it adds minutes, adds only a non-error template: no step above changes.
