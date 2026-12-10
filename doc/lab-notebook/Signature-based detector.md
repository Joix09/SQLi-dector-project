# Phase 4: signature-based detector

## Goal
Signature-based detector with rules grounded in the attack taxonomy, log and block modes,
versioned rule set and unit tests.

## What I did
- Detector core (plain Java): Normalizer, Rule, RuleSet (loads rules-<version>.tsv), SignatureDetector.
- DetectorFilter (servlet filter, order HIGHEST_PRECEDENCE+20, after the request logger).
- Rule set v1 = R1–R8 from paper Table 5, each documented in doc/detector-rules.md.
- Request log now has: detector (on/off), detector_decision (off/clean/alert/block), detector_rules.
- Compose: app-vulnerable-detector (C1) and app-secure-detector (C4).
- Unit tests: 24 detector tests (per rule, evasion, benign, known FP, known gaps) + 7 validator tests.
- tools/detector_check.py + scripts/detector-check.sh: functional check in the running lab.

## Results / observations
- Unit tests: 31 run, 0 failures, 0 errors, 0 skipped (`docker compose build app-vulnerable`;
  NormalizerTest 8, RuleSetTest 3, SignatureDetectorTest 13, InputValidatorTest 7). The build uses `mvn -q`,
  which hides the summary when all tests pass, so the counts come from the build stage's surefire reports.
- ./scripts/smoke-test.sh: all checks passed on all 5 targets (vulnerable, secure, waf->vulnerable,
  vulnerable+detector, secure+detector).
- ./scripts/detector-check.sh in log mode: RESULT: all checks passed (16/16 on C1 and 16/16 on C4).
  The 11 attack cases (R1–R8 + space2comment evasion + known FP) give decision=alert with the expected rule,
  but the request still reaches the app (C1: 200/500, C4: 400 from the validator). The 5 benign cases and the
  known v1 gap give decision=clean.
- ./scripts/detector-check.sh in block mode (DETECTOR_MODE=block): RESULT: all checks passed (16/16 on C1 and
  16/16 on C4). All 11 attack cases give decision=block, status=403, also the known FP (R4), as expected. The
  benign cases and the known gap stay clean and are not blocked. Afterwards I set DETECTOR_MODE back to log.
- record-versions.sh: the Java row was empty because `java -version` writes to stderr and the `dc` helper
  drops stderr. Fixed the script (runs `java -version 2>&1` inside the container); versions.md is now complete.
- Found while writing the checks: v1 does NOT catch the login bypass `x') or ('1'='1`
  (tautology after a closing parenthesis, because the password is inside md5('...')).
  Kept v1 identical to the paper and documented it as a known gap -> candidate for v2.

## Decisions and why
- Rules in a separate versioned file, so tuning (v1 -> v2) can be reported and v1 stays reproducible.
- Measurements in log mode: the attacker sees no difference, so sqlmap behaves the same in C0 and C1.
- All matching rules are logged (not only the first) to attribute detections and false positives.
- Labels (X-Lab-Label) are never inspected by the detector.
- Phase 5: run sqlmap with --random-agent so that CRS cannot detect the tool name instead of the payload.

