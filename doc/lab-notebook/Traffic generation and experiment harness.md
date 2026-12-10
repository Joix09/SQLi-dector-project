# Phase 5: traffic generation and experiment harness

## Goal
Repeatable, labelled experiment: benign + sqlmap traffic against C0–C4, per technique and with
evasion tampers, 3 repeats, results saved as CSV.

## What I did
- lab_lib.py: configs C0–C4 -> targets, endpoints/contexts, techniques B/E/U/S/T/Q, tamper split
  (tuning vs test), label build/parse, sqlmap command builder, and a guard that refuses any target
  that is not a lab container.
- benign_traffic.py: normal + tricky-but-harmless requests (O'Brien, "select a size", semicolon in
  a review, "European Union", ...), each labelled role=benign.
- attack_traffic.py: one sqlmap run per technique per endpoint (Category A) and per tamper
  (Category B), with --random-agent and --flush-session; writes results/runs.csv.
- run-experiment.sh: repeats × configs, reset-db before each, benign then attack, then collect.
- collect_results.py: merges app logs + WAF audit + runs manifest into results/requests_all.csv,
  results/waf_all.csv (labels split into lbl_* columns).
- doc/experiment-plan.md: the full test matrix and fairness notes.

## Decisions and why
- Evasion limited to product+search endpoints by default (--evasion-endpoints) to keep runtime
  sane; full matrix available with --evasion-endpoints all.
- Tuning tampers != test tampers, so v2 tuning is not fitted to the evaluation payloads.
- --random-agent in every run so CRS cannot flag the tool name instead of the payload.
- Measurement in detector log mode + WAF DetectionOnly; blocking only for the attack-success test.

## Results / observations
- Default scope: (24 Category A + 36 evasion) × 5 configs × 3 repeats = 900 sqlmap runs.
- (fill in) ./scripts/run-experiment.sh 1 "base" output
- (fill in) results/runs.csv: how many injectable per config (expect many for C0/C1/C2, ~0 for C3/C4)
- (fill in) results/requests_all.csv and waf_all.csv row counts

