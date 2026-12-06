---
name: Verify Phase 6 against the landed revision
overview: 'Audit Phase 6 independently using repository contents and existing check results. Leave PR #24 and its build with RUS515.'
created_at: 2026-12-06T18:00:45Z
author: a3ac49d0b61880e5a3c2d5c064952f1e8ea484e816f53770c54987e82626b347
model: chatgpt/gpt-6.2-astra
machine: aura-rus624-a3ac
todos:
- id: landing
  content: 'Establish PR #24 landing and collect existing check evidence from RUS515.'
  status: pending
  phase: Verification
- id: coverage
  content: Trace all Phase 6 gates, screens, documentation and review materials to the audited revision.
  status: pending
  phase: Verification
- id: decision
  content: Report the closure decision and outstanding gaps to COO7.
  status: pending
  phase: Verification
---

# Verify Phase 6 against the landed revision

Audit Phase 6 independently using repository contents and existing check results. Leave PR #24 and its build with RUS515.

## Todos

- [ ] Establish PR #24 landing and collect existing check evidence from RUS515.
- [ ] Trace all Phase 6 gates, screens, documentation and review materials to the audited revision.
- [ ] Report the closure decision and outstanding gaps to COO7.

<!-- end of generated header: edit below -->

## Establish what landed
The queue targets `master`, per `.aura/merge-queue.toml`. Use read-only PR and Git evidence to identify #24's repaired head, checks and landing commit. Distinguish work on a branch from work present on the target. Reuse RUS515's evidence rather than triggering builds.

## Check the exit criteria
Use `docs/security/pq-hardening-plan.md` lines 275–294 and 642–661 as the acceptance list. Trace cleanup, advisory review, hard dependency bans, the linked dependency tree, machete and shipped proof-verification features to source and existing results. Check decoder fuzz coverage, negative proof and per-request authorization tests, and whether honest traffic succeeds during the multi-node flood test.

Inspect both create and join encrypted-channel screens, not just library support, and look for their inclusion in the review scope. Compare the README, protocol guide, specs and whitepaper with the landed behavior. Verify that the independent-review package identifies the z2z and proof specifications, threat model and test evidence for the audited revision.

## Report the decision
Report verified items, known failures and missing evidence separately, with commit, path or check references. Do not repair code, rerun the build or declare closure on the strength of a pending PR.
