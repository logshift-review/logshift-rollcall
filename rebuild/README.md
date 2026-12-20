# Rebuilding LogShift from the public benchmarks

These scripts rebuild LogShift (Sec. 3) from the five public benchmarks: they convert every incident
into one layout, add the candidate services, assign the tiers of App. A.3 and select the 887 scored
incidents. They make no LLM call. The tiers decide which incidents are answerable from logs; they
use counts and thresholds, which is fine here, because they define the benchmark and are not part
of RollCall.

## Data

Download the five benchmarks into one directory, `LOGSHIFT_RAW`, in this layout:

| Benchmark | Version used | Path under `LOGSHIFT_RAW` |
|-|-|-|
| RCAEval | Hugging Face dataset `phamquiluan/RCAEval`, revision `afeacb11bcc94dadfd1c8f483ee4377b2b8b614e` | `RCAEval/cases.parquet`, `RCAEval/<case>/logs.parquet` |
| Cloud-OpsBench | `https://github.com/LLM4Ops/Cloud-OpsBench`, commit `ea05dafbc87b5985df8721622d63d4229c2b4224` | `Cloud-OpsBench/benchmark/<system>/.../metadata.json` and `raw_data/logs.json` |
| AIOps2025 | AgenticOpsEval repository, commit `69cf36430b43024d02530c610b1a4738b5c9a7fb` | `AgenticOpsEval/AIOps2025/groundtruth.jsonl`; the daily log archives extracted to `AgenticOpsEval/AIOps2025_logs/<date>/log-parquet/` |
| RCA100 | RCA-100 v1.1, shipped with the same AgenticOpsEval commit | `AgenticOpsEval/RCA100/cases/t*/`, `AgenticOpsEval/RCA100/answer_key/` |
| OpenRCA | the OpenRCA dataset release (Bank, Market cloudbed-1 and cloudbed-2) | `OpenRCA/Bank/`, `OpenRCA/Market/cloudbed-1/`, `OpenRCA/Market/cloudbed-2/`, each with `record.csv` and `telemetry/` |

Set `LOGSHIFT_OPENRCA` if the OpenRCA data live elsewhere. Each benchmark keeps its own license
(MIT for RCAEval and Cloud-OpsBench, CC BY-NC 4.0 for AIOps2025, CC BY-NC-SA 4.0 for RCA100, the
terms of its repository for OpenRCA).

## Running

Python 3.10 or later with pandas 2 and pyarrow. From this directory:

```
export LOGSHIFT_RAW=/path/to/raw LOGSHIFT_OUT=/path/to/output
python convert_v2.py          # RCAEval, Cloud-OpsBench, AIOps2025, RCA100
python convert_openrca.py     # OpenRCA
python add_candidates.py      # candidate services per system
python tier_r2.py             # tiers of App. A.3, main setting and sensitivity settings
python tier_openrca.py        # the same rules on OpenRCA
python export_main.py         # main tier table
python bench.py               # tier counts and scored.csv
```

With 8 worker processes the whole run takes about 20 minutes and writes about 5.4 GB. The
conversion disables pandas' numexpr backend, which can return wrong results on comparisons over
a million rows; with it disabled, two runs give the same outputs.

## Expected result

| | Incidents | A | B | X1 | X2 | X3 | Scored |
|-|-|-|-|-|-|-|-|
| This rebuild | 1,900 | 775 | 128 | 32 | 392 | 573 | 887 |
| Table 1 of the paper | 1,900 | 775 | 128 | 34 | 391 | 572 | 887 |

`scored.csv` is identical to `data/manifest.csv`. Two unanswerable incidents differ from Table 1:
AIOps2025 `bd9203a8-568` (counted as X1 in Table 1, X2 here) and OpenRCA `Bank#4` (X1 there, X3
here). In
the conversion behind the paper their logs came out empty, most likely through the numexpr error
above; with complete logs they move to another excluded tier. Tiers A and B, the 903 answerable
incidents and the 887 scored incidents are the same.

## Files

| File | Step |
|-|-|
| `convert_v2.py` | converts four benchmarks; removes the lines written by the fault-injection tooling (Sec. 3.3) |
| `convert_openrca.py` | converts OpenRCA, with the documented component lists of its systems as candidates |
| `add_candidates.py` | candidates of an incident: all services seen in the incidents of its system |
| `tier_v2.py` | first version of the tier rules; `tier_r2.py` reuses its masking and anomaly test |
| `tier_r2.py` | the tier rules of App. A.3, revised once after a first manual inspection and frozen before any method was evaluated |
| `tier_openrca.py` | applies `tier_r2.py` to OpenRCA |
| `export_main.py` | writes the main tier table |
| `bench.py` | tier counts and the scored incidents |
