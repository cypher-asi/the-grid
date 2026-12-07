---
name: Migrate Grid consumers to standalone ZID 0.5
overview: Use the verified cypher-asi/zid revision as the sole ZID implementation, with versioned Grid writes and explicit compatibility checks for previously issued identities and records.
created_at: 2026-12-07T03:07:09Z
author: 22b89e7a3e8cbd9014548e90f66535342b2bbd5b782d7127c0bc27a6112d72f5
model: chatgpt/gpt-6.2-astra
machine: aura-rus634-22b8
todos:
- id: baseline
  content: Capture historical Grid fixtures and compare with pinned upstream vectors.
  status: pending
  phase: Baseline
- id: formats
  content: Pin ZID and establish versioned Grid identity, signature and envelope handling.
  status: pending
  phase: Integration
- id: consumers
  content: Migrate program, SDK, node and vault consumers and their tests.
  status: pending
  phase: Integration
- id: cleanup
  content: Remove duplicated ZID code and obsolete build and documentation references.
  status: pending
  phase: Integration
- id: validate
  content: Validate clean resolution, compatibility and consumer tests, then ship.
  status: pending
  phase: Verification
---

# Migrate Grid consumers to standalone ZID 0.5

Use the verified cypher-asi/zid revision as the sole ZID implementation, with versioned Grid writes and explicit compatibility checks for previously issued identities and records.

## Todos

- [ ] Capture historical Grid fixtures and compare with pinned upstream vectors.
- [ ] Pin ZID and establish versioned Grid identity, signature and envelope handling.
- [ ] Migrate program, SDK, node and vault consumers and their tests.
- [ ] Remove duplicated ZID code and obsolete build and documentation references.
- [ ] Validate clean resolution, compatibility and consumer tests, then ship.

<!-- end of generated header: edit below -->

## Upstream and compatibility baseline
The Grid README links to `https://github.com/cypher-asi/zid`, whose README traces its PQ implementation back to Grid commit `ce78353`. Its public master resolves to `73113c010d4bd7a27068ddaf76a7efc9096af8de` (package 0.5.0). Pin that full revision rather than a moving branch or a similarly named registry package. Before removing `crates/zid`, capture representative old Grid identity, vault, program and envelope records using public test-only inputs. Compare derivation and encodings with upstream `tests/vectors`; do not infer compatibility from package version numbers.

## Reads, writes and identity continuity
Grid's envelope suite 1 stores 32-byte fingerprints, while upstream writes 49-byte role-specific fingerprints. The signature bytes alone do not identify their signing context. In `grid-crypto`, `grid-programs/{zid,interlink}`, `grid-sdk`, `zode` and `zode-bin`, dispatch by explicit Grid format version: verify old records only under the documented legacy rules, never retry failed current signatures as legacy. Use purpose-specific signing contexts, certified machine capabilities and the bound key derivation API for new records. Verify certificates against the expected identity and machine rather than trusting legacy metadata as new authority.

Keep existing DID-based addresses and stored vault identity references resolvable; never silently replace a lookup key with the new DID. Check legacy shares and passwords against the recorded identity before any migration write. If a format or identity cannot be supported safely, report the exact incompatibility and withhold that change rather than silently losing access.

## Dependency and verification gates
Update workspace and separate fuzz manifests and lockfiles, keeping `testkit` out of production dependencies. Retain Grid-specific integration and `grid-programs-zid`, remove `crates/zid`, and audit CI, build inputs, dependency policy and operator documentation for obsolete local paths or commands. Validate both lockfiles from a clean checkout without compiling fuzz targets.

Exercise old Grid fixtures and pinned upstream vectors through consumers, including negative tests for role/context confusion, key mismatch, tampering and downgraded formats. Check disk again before full builds, then run locked consumer and workspace tests and project lint checks. Ship only after reviewing the compatibility results; report the SHA, test outcomes and any migration limitations.
