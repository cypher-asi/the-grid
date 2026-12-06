# P5 spike: Plonky3 STARK shape proofs

Phase 5 spike of the PQ-only hardening plan (`docs/security/pq-hardening-plan.md`, `p5-stark-spike`).
Time-boxed research, run on 2026-12-06. It touches no existing code. The prototype is the standalone
crate `spikes/p5-stark`, which is not a member of the workspace.

## Verdict

**Go.** Plonky3 `p3-uni-stark` 0.8.0 with `HidingFriPcs` proves the full shape statement in
zero-knowledge mode, with no trusted setup and no preprocessed commitment.

- **Security:** 128 bits *proven*, per Plonky3's own soundness calculator.
- **Size and speed:** proofs are about **245 KiB** for both buckets. Proving takes about 130 ms and
  verifying about 50 ms on a laptop.
- **What p5-shape-a should take from the spike:**
  - the parameters in [Decisions](#decisions);
  - the AIR design below;
  - the size limits and toolchain bump in [Risks for p5-shape-a](#risks-for-p5-shape-a).

## What was built

`spikes/p5-stark` (about 2,000 lines with tests; run it with `cargo +1.99.1 ...` from that folder):

| Module | Content |
| --- | --- |
| `params.rs` | Field, sponge geometry, buckets, domain tags |
| `cipher.rs` | Native Poseidon2 duplex cipher, ciphertext hash, padding codec, blob format |
| `air.rs` | `ShapeAir`: two Poseidon2 sub-AIRs, periodic selectors, chaining, IV, output and padding constraints |
| `trace.rs` | Witness generation (honest, or from an arbitrary padding claim for negative tests) |
| `config.rs` | ZK `StarkConfig`, OS-seeded RNGs, domain-separated transcript, `prove_shape` / `verify_shape` |
| `security.rs` | Soundness via `p3_uni_stark::StarkSecurityParams`; minimum-query search |
| `bench.rs`, `main.rs` | `sweep` and `measure` CLI, printing the tables below |

Tests (`cargo +1.99.1 test --release`, 19 tests, all passing):

- **Cipher:** encryption round-trips, rejects tampering and wrong ids, and the blob rejects
  non-canonical elements.
- **AIR permutation:** the AIR's Poseidon2 rows equal `default_koalabear_poseidon2_24`, the
  library's published permutation.
- **Honest traces:** they satisfy the AIR for content lengths 0, 1, 2, 3, 4, 500 and full capacity,
  in both buckets.
- **Malformed padding:** each case below fails the specific padding constraint aimed at it:
  - a non-zero byte after the content;
  - a non-zero element after the content;
  - a length header that disagrees with the content;
  - a negative or oversized length.
- **End to end in ZK mode:** honest proofs verify for both buckets. These are rejected:
  - a wrong program id, sector id or hash;
  - a proof checked against the other bucket;
  - tampered proof bytes (rejected without a panic escaping).

  Two proofs of the same witness differ, and the zk randomizer is committed and opened.

## The statement and the AIR

For a bucket of `n` blocks, the public inputs are `program[11] || sector[11] || ciphertext_hash[12]`
(KoalaBear elements; a 32-byte id is packed 3 bytes per element). The witness is a key, a nonce and
the plaintext.

**Cipher.** A Poseidon2-KoalaBear width-24 duplex with rate 12 and capacity 12. It uses the library's
published constants: Grain LFSR, `R_F = 8`, `R_P = 23`, S-box `x^3`.

- The initial state is `[key(12) | nonce(8), ENC, n, VERSION, 0]`. It is permuted, then the
  program id is absorbed, permuted, the sector id is absorbed, and permuted again.
- Each block computes `ct = rate + pt`, sets the rate to `ct`, and permutes.
- The tag is the rate after the last block (12 elements).

**Ciphertext hash.** A Poseidon2-24 sponge with the same geometry. The initial state is
`[nonce(8), 0(4) | HSH, n, VERSION, 0(9)]`. It absorbs the program id, the sector id, every
ciphertext block and the tag, and the digest is the final rate (12 elements, 372 bits). A zode
computes it natively from the blob and the two ids (`cipher::ciphertext_hash`).

**Padding.** Element 0 is the content length in bytes. The content follows, 3 bytes per element
(little-endian). Everything after it is zero.

| Bucket | Blocks | Plaintext elements | Content capacity | Blob (nonce, ciphertext, tag, 4 B per element) |
| --- | --- | --- | --- | --- |
| 1 KB | 29 | 348 | 1041 B | 1472 B |
| 4 KB | 114 | 1368 | 4101 B | 5552 B |

Both capacities are at least what `pad_to_bucket` allows today (1020 B and 4092 B).

**AIR.** Each row holds the two permutations `E` (cipher) and `H` (hash), at 239 columns each. Both
are checked by `p3-poseidon2-air`'s `Poseidon2Air` over `SubAirBuilder`. The remaining 53 columns
are padding bookkeeping (plaintext, mask, count, length, unused-byte flags, boundary element and its
24 bits), for 531 columns in total.

- **Rows:**
  - row 0 is the IV;
  - rows 1 and 2 absorb the program and sector ids;
  - rows 3..n+2 hold one data block each;
  - row n+3 absorbs the tag and outputs the digest.
- **Constraints:** 728 in total, all of degree at most 3:
  - chaining from `next.input` to `local.output + absorbed`;
  - the IV constants, with E's nonce equal to H's nonce (this binds the private nonce into the
    public hash);
  - digest equals the public values;
  - **padding:** the mask is boolean, non-increasing, 1 on the header and 0 after the last block;
    plaintext under a 0 mask is zero; `len = 3 * (count - 1) - unused` with `unused` in {0, 1, 2};
    the boundary element decomposes into 24 bits with its `unused` top bytes zero. Together these
    rule out a stray byte or element after the content, a wrong length, a negative length and an
    oversized length.
- **Row selectors are periodic columns** (period = trace height). The verifier evaluates them
  itself. Preprocessed columns were rejected: under `HidingFriPcs` their commitment is salted, so it
  would become a setup artifact everyone has to trust.
- **Not checked:** content elements other than the boundary element are not range-checked to 24
  bits. A writer can store elements that fail to decode, which honest readers reject. That is
  schema territory (p5-shape-b).

## Zero knowledge: confirmed, with caveats

`HidingFriPcs` (`p3-fri/src/hiding_pcs.rs`) does the following:

- It masks every committed column with `N` random values (the trace is committed on a doubled
  domain).
- It adds a random codeword and randomizes the quotient chunks, following eprint 2024/1037,
  Section 4.2.
- With `MerkleTreeHidingMmcs`, every Merkle leaf is salted, so opened rows and Merkle paths reveal
  nothing about unopened rows.

The spike's `proofs_are_randomized` test confirms the structure: proofs of the same witness differ,
and the randomizer commitment and openings are present.

Caveats. Each one needs a guard in p5-shape-a:

1. **Hiding is not enforced by types.** Both MMCSs must be the hiding kind, and the PCS needs at
   least `EF::DIMENSION` random codewords. `config.rs` builds both. Nothing stops a later change
   from swapping in `MerkleTreeMmcs` and silently losing zero knowledge.
2. **Seeding.** Every upstream example and test seeds the salt and mask RNGs with
   `seed_from_u64`. Copying one makes the masks reproducible and leaks the witness. The spike uses
   ChaCha20 seeded from the OS (`entropy::os_rng`), creates a fresh configuration per proof, and
   never puts `seed_from_u64` on a production path.
3. **Prover data is single-use.** Private prover data may be opened only once. Upstream enforces
   this at runtime, and it means one configuration per proof.
4. **Height budget.** Hiding requires `N >= 2 * (num_queries + D * opening_points)`. It is checked
   at runtime; `config::log_height` sizes the trace to satisfy it. As a result, the 1 KB and 4 KB
   buckets both need 128 rows with the chosen parameters, so **they cost the same**.
5. **Degree under ZK.** The maximum constraint degree must be at most the blowup, not blowup + 1.
   The degree-3 Poseidon2 AIR therefore needs a blowup of at least 4.
6. **What stays public:** the bucket, the AIR, the public values (both ids and the digest), and the
   blob (nonce, ciphertext, tag). The proof size is constant per configuration.
7. **What the transcript binds:** the commitments, the public values and the AIR's shape. It does
   not bind the constraint polynomials or the periodic values. So:
   - The verifier must build the AIR from the bucket, never from anything in the proof.
   - The spike's challenger starts from a domain separator: protocol id, version, bucket, field
     degree and FRI and grinding parameters.
   - `verify_shape` also checks `degree_bits` against the expected height.
8. **Verifier panics.** The Plonky3 README's known issue: "The verifier may panic on certain
   malformed proofs." `verify_shape` wraps `verify` in `catch_unwind` and treats a panic as a
   rejection. The node must therefore keep `panic = "unwind"`; the workspace does not set
   `"abort"` today.
9. **Audit coverage.** The 2024 Least Authority audit of Plonky3 predates `HidingFriPcs`, the
   hiding MMCS and `p3-security`. Treat the ZK code as unaudited.

## Field and FRI parameters

**Field.** KoalaBear (`p = 2^31 - 2^24 + 1`).

- It has an `x^3` S-box, so Poseidon2 constraints have degree 3, compared with 7 for BabyBear.
- It ships published Poseidon2 constants for widths 16, 24 and 32.
- It has degree-4, quintic and degree-8 extensions.

**Hashes.** Merkle commitments and Fiat-Shamir use Keccak-256 (`MerkleTreeHidingMmcs` over
`PaddingFreeSponge<KeccakF>` and `SerializingChallenger32`), which gives 128-bit collision
resistance. A Poseidon2 Merkle digest of 8 KoalaBear elements would cap at about 124 bits.

**Fixed settings.** Salts are 5 elements (155 bits). Query proof-of-work is 16 bits and batch
proof-of-work is 10 bits; commit-phase and out-of-domain proof-of-work are 0. Folding is binary and
the final polynomial is constant.

**Sweep.** `cargo +1.99.1 run --release -- sweep` reports the smallest query count that reaches 128
bits. Levels are shown as conjectured/proven, from Plonky3's calculator:
- Conjectured: the "random words" regime, eprint 2025/2010.
- Proven: eprint 2024/1553 with the Johnson MCA bound from 2026/2056.

Both are capped at 128 by Keccak's collision resistance.

| EF degree | blowup | conjectured >= 128: queries (bits) | height | proven >= 128: queries (bits) | height |
| --- | --- | --- | --- | --- | --- |
| 4 (123 b) | 4 to 32 | not reachable: at most 105 to 107 bits even with 600 queries | - | not reachable | - |
| 5 (154 b) | 4 | 57 (128/72) | 2^8 | 121 (128/128) | 2^9 |
| 5 (154 b) | 8 | 38 (128/72) | 2^7 | 80 (128/128) | 2^8 |
| 5 (154 b) | 16 | 29 (128/73) | 2^7 | 61 (128/128) | 2^8 |
| 5 (154 b) | 32 | 23 (128/73) | 2^7 | **50 (128/128)** | 2^7 |
| 8 (247 b) | 4 | 57 (128/72) | 2^8 | 113 (128/128) | 2^9 |
| 8 (247 b) | 8 | 38 (128/72) | 2^7 | 75 (128/128) | 2^8 |
| 8 (247 b) | 16 | 29 (128/73) | 2^7 | 57 (128/128) | 2^8 |
| 8 (247 b) | 32 | 23 (128/73) | 2^7 | 45 (128/128) | 2^7 |

The table is identical for the 1 KB and 4 KB buckets.

- **Degree-4 extension:** it cannot reach 128 bits at any query count; the field size and
  batching terms cap it.
- **Conjectured-only configurations:** they sit at about 72 proven bits.

**Choice.** Quintic extension, blowup 32, 50 queries: 128 bits proven.

- **Selection rule:** prefer proven 128 when its proof is at most about 2x the conjectured one.
  At blowup 32 the ratio is 1.8x (245 KiB against 135 KiB). The proven configuration at blowup 32
  is also the same size as the conjectured one at blowup 4.
- **Why not the degree-8 extension:** it saves 5 queries but its elements are larger. The proofs
  come out about 3% bigger and proving is slower.
- **Hiding budget:** `2 * (50 + 5 * 2) = 120`, so 128 rows. The 4 KB bucket uses 118 of them.
- **Not swept:** blowup 64. It should cut a few more queries at twice the LDE size.

## Measurements

`cargo +1.99.1 run --release -- measure 10` reports medians of 10 runs on full-capacity content
(1041 B and 4101 B).

- **Prove time** includes trace generation and uses fresh OS keys, nonces and RNGs each run.
- **Proof size** is the postcard encoding.
- **Machine:** Intel Core Ultra 7 258V (8 cores), generic x86-64 build, `parallel` feature. The
  machine was shared, with load average about 11, so the timings are noisy upper bounds. Outliers of
  2x appear in single rows. A `-C target-cpu=native` build was not measurably faster.

| EF | blowup | queries | bucket | height | conj/proven | proof | blob | prove | verify |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 5 | 4 | 57 | 1 KB | 2^8 | 128/72 | 244.5 KiB | 1472 B | 99 ms | 50.5 ms |
| 5 | 4 | 57 | 4 KB | 2^8 | 128/72 | 242.0 KiB | 5552 B | 86 ms | 50.2 ms |
| 5 | 8 | 38 | 1 KB | 2^7 | 128/72 | 175.9 KiB | 1472 B | 102 ms | 49.4 ms |
| 5 | 8 | 38 | 4 KB | 2^7 | 128/72 | 171.8 KiB | 5552 B | 94 ms | 49.6 ms |
| 5 | 16 | 29 | 1 KB | 2^7 | 128/73 | 149.7 KiB | 1472 B | 111 ms | 50.6 ms |
| 5 | 16 | 29 | 4 KB | 2^7 | 128/73 | 150.9 KiB | 5552 B | 116 ms | 50.3 ms |
| 5 | 32 | 23 | 1 KB | 2^7 | 128/73 | 134.0 KiB | 1472 B | 141 ms | 49.3 ms |
| 5 | 32 | 23 | 4 KB | 2^7 | 128/73 | 136.2 KiB | 5552 B | 139 ms | 52.6 ms |
| 5 | 4 | 121 | 1 KB | 2^9 | 128/128 | 491.6 KiB | 1472 B | 125 ms | 50.8 ms |
| 5 | 4 | 121 | 4 KB | 2^9 | 128/128 | 491.6 KiB | 5552 B | 222 ms | 69.6 ms |
| 5 | 8 | 80 | 1 KB | 2^8 | 128/128 | 340.1 KiB | 1472 B | 357 ms | 85.0 ms |
| 5 | 8 | 80 | 4 KB | 2^8 | 128/128 | 342.2 KiB | 5552 B | 103 ms | 50.9 ms |
| 5 | 16 | 61 | 1 KB | 2^8 | 128/128 | 291.3 KiB | 1472 B | 155 ms | 55.1 ms |
| 5 | 16 | 61 | 4 KB | 2^8 | 128/128 | 289.0 KiB | 5552 B | 142 ms | 49.4 ms |
| **5** | **32** | **50** | **1 KB** | 2^7 | **128/128** | **243.4 KiB** | 1472 B | **132 ms** | **50.9 ms** |
| **5** | **32** | **50** | **4 KB** | 2^7 | **128/128** | **247.2 KiB** | 5552 B | **127 ms** | **49.7 ms** |
| 8 | 16 | 57 | 1 KB | 2^8 | 128/128 | 310.5 KiB | 1472 B | 169 ms | 53.0 ms |
| 8 | 16 | 57 | 4 KB | 2^8 | 128/128 | 308.5 KiB | 5552 B | 226 ms | 56.0 ms |
| 8 | 32 | 45 | 1 KB | 2^7 | 128/128 | 251.9 KiB | 1472 B | 187 ms | 64.2 ms |
| 8 | 32 | 45 | 4 KB | 2^7 | 128/128 | 252.6 KiB | 5552 B | 118 ms | 48.5 ms |

**Where the bytes go** (chosen configuration, 4 KB, 248 KiB total):

| Part | Size | Share |
| --- | --- | --- |
| Main-trace rows opened at the 50 queries | 105 KiB | 42% |
| FRI commit-phase openings | 54 KiB | 22% |
| Input Merkle paths | 48 KiB | 19% |
| Out-of-domain openings (531 columns at 2 points) | 22 KiB | 9% |
| Quotient and random-codeword rows | 18 KiB | 7% |
| Commitments | 0.1 KiB | - |

**Where the verify time goes.** About **38 ms of the 50 ms** is Plonky3 re-deriving the constraint
degree symbolically on every call (`get_log_num_quotient_chunks_for_domain` over 728 constraints,
measured on its own). Actual verification is about 12 ms. The prover pays the same fixed cost.

## Risks for p5-shape-a

- **Proof size versus wire limits.** A proof is about 245 KiB, against 128 bytes for Groth16.
  - `MAX_BATCH_ENTRIES = 64` and `MAX_BATCH_PAYLOAD_BYTES = 4 MiB` in
    `crates/grid-core/src/sector_protocol.rs` now fit about 16 proofs per batch. Lower the entry cap
    or raise the byte cap.
  - libz2z's message limit must exceed about 260 KiB per append, including the envelope and two
    ML-DSA-87 signatures. The gossip `max_transmit_size` of 2 MiB in grid-net is fine until libp2p
    goes.
  - Decide whether zodes store proofs. Storing one costs about 240 bytes per byte of 1 KB data;
    verifying on ingest and storing only the verdict avoids that.
- **Verification is a DoS lever.** About 50 ms of CPU per append, mostly the fixed symbolic cost.
  Verify only after the signature and the per-peer budget checks pass, as libz2z already orders
  them. Either upstream a cached-degree verify entry point or patch it.
- **Toolchain.** Plonky3 0.8 is edition 2024 and uses `maybe_uninit_slice`, which is stable since
  Rust 1.93. The workspace builds with 1.90 today, so p5-shape-a must raise the toolchain. The
  spike pins 1.99.1 in `rust-toolchain.toml`. The harness here overrides it, so commands use
  `cargo +1.99.1`.
- **Upstream churn.** 0.8.0 is weeks old, 0.9.0-rc.2 is out, and the API moved a lot between
  releases. Pin `=0.8.0` on every `p3-*` crate and review each bump as a cryptographic change.
- **Sector ids are variable-length** (`SectorId(Vec<u8>)`). The AIR takes 32 bytes, so p5-shape-a
  must bind `H(sector_id)` (or cap the length) and say so in the spec.
- **Key derivation.** The cipher key is 12 KoalaBear elements. The GRID `SectorKey` (32 bytes) must
  be expanded with HKDF-SHA-512, for example 12 x 8 bytes reduced mod `p`, which has negligible
  bias. The spike draws random keys directly.
- **A keyed Poseidon2 duplex as a cipher** is less studied than Poseidon2 as a hash, and cryptanalysis
  of small-field Poseidon2 is ongoing. The 372-bit capacity leaves margin. Add the construction to
  the p6-review package. Nonces are 248-bit random; reusing a nonce with the same key reuses the
  keystream.
- **`ShapeProof` format changes:**
  - a new `ProofSystem` variant;
  - a 48-byte digest (12 elements) instead of the 32-byte `CiphertextHash`;
  - the blob becomes `nonce || ciphertext || tag`, at 4 bytes per element, and parsing must reject
    non-canonical elements (as `Sealed::from_bytes` does);
  - `schema_hash` stays unchecked until p5-shape-b.
- **Both buckets cost the same.** With these parameters the hiding budget sets 128 rows, so
  1 KB and 4 KB proofs are equal in size and time. Keep the buckets for blob size; do not expect the
  small one to be cheaper. Up to 124 blocks (about 4.4 KB) fit 128 rows; 8 KB would need 256 rows
  (about 2x the prover work, and one more Merkle level).
- **Possible size cuts.** None of these were measured.
  - Drop the in-AIR hash `H`. The verifier already holds the ciphertext, so the AIR can take it as
    periodic columns and bind it into the transcript through the domain separator. That
    transcript step is mandatory, because periodic values are not bound and the statement would
    otherwise be malleable. This removes 239 columns: about 23% of the proof (to roughly 190 KiB)
    and about half of the prover's trace. The ciphertext hash then becomes any native hash, for
    example SHA-256.
  - Fixed-width field encoding instead of postcard varints.
  - Blowup 64.

## Risks for p5-shape-b

- **Byte-level schema checks need range checks.** A bit decomposition costs 24 columns per element,
  about 290 more columns per row. That roughly doubles the trace and grows the proof by 40-50%.
- **Lookups.** `p3-uni-stark` has no lookups. `p3-batch-stark` has LogUp, with a range table of
  2^8 or 2^16, but whether its lookups compose with `HidingFriPcs` in ZK mode is unverified. The
  Plonky3 README flags at least one lookup example as not zero-knowledge. Check this first: it
  decides whether shape-b stays on uni-stark.
- **Schema parsing in the AIR.** Parsing CBOR or variable layouts in-AIR would be a large and fragile
  constraint system. Prefer fixed-layout schemas, where each field is at a fixed offset with a type,
  so conformance becomes per-position range and enum checks selected by periodic columns.
- **The content range gap.** Until shape-b, content elements are not range-checked (see the AIR
  section). Shape-b closes it as a by-product.

## Decisions

These are recommendations for p5-shape-a; change them here if needed.

1. **Backend:** Plonky3 `p3-uni-stark` + `HidingFriPcs` 0.8.0, every `p3-*` crate pinned exactly.
2. **Field:** KoalaBear base, quintic trinomial extension (`X^5 + X^2 - 1`). The degree-4 extension
   is ruled out because it cannot reach 128 bits.
3. **FRI:** blowup 32 (`log_blowup = 5`), 50 queries, query proof-of-work 16, batch proof-of-work
   10, commit and out-of-domain proof-of-work 0, binary folding, constant final polynomial. This
   gives **128 bits proven**.
4. **Hiding:** `MerkleTreeHidingMmcs` with 5 salt elements, random codewords equal to the extension
   degree, all RNGs ChaCha20 seeded from the OS, a fresh configuration per proof, and trace height
   from `config::log_height`.
5. **Commitment and Fiat-Shamir hash:** Keccak-256. Fiat-Shamir starts from a domain separator
   covering the protocol id, version, bucket and every parameter.
6. **In-proof cipher and hash:** Poseidon2-KoalaBear-24 with the published constants, rate 12 and
   capacity 12. Key is 12 elements, nonce 8, tag 12, digest 12, and the domain tags and version
   are in the IV.
7. **Selectors:** periodic columns only. No preprocessed trace, so no setup artifacts.
8. **Verifier hardening:** `catch_unwind` with a panic treated as rejection, `degree_bits` checked,
   and the AIR built from the bucket only.
9. **Encoding:** postcard for now. Fixed-width encoding is a follow-up.

**Next step:** p5-shape-a creates `crates/grid-proof-stark` from the spike's `cipher`, `air`,
`trace` and `config` modules. In the same change it raises the toolchain to Rust 1.93 or newer and
resizes the sector protocol limits. It should first try dropping the in-AIR hash, as described in
[Risks for p5-shape-a](#risks-for-p5-shape-a).

## Reproduce

```sh
cd spikes/p5-stark
cargo +1.99.1 test --release                 # 19 tests
cargo +1.99.1 run --release -- sweep         # security table
cargo +1.99.1 run --release -- measure 10    # size and timing table
```
