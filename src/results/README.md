# results/

Consolidated, labelled data from the Phase 5 experiment. These CSVs are the input to Phase 6.

| File | Produced by | One row per |
|---|---|---|
| `runs.csv` | `attack_traffic.py` | sqlmap run (technique × endpoint × tamper × config × repeat) |
| `requests_all.csv` | `collect_results.py` | HTTP request seen by an app build (incl. detector decision) |
| `waf_all.csv` | `collect_results.py` | ModSecurity/CRS audit entry (C2 detection) |
| `raw/` | sqlmap | raw tool output per run — **git-ignored** (large, regenerable) |

The ground-truth label of every request is in the `lbl_*` columns (role, config, endpoint,
technique, category, tamper, set, repeat, batch). Regenerate everything with
`./scripts/run-experiment.sh`; re-consolidate logs with `./scripts/collect-results.sh`.
