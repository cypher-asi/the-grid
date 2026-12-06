# Proofs (v0.3.0)

This document specifies the two proof statements of the GRID: the **shape proof** attached to
encrypted sector entries and the **Zephyr spend proof** carried by spend transactions. Both are
zero-knowledge Plonky3 STARKs (`crates/grid-proof-stark`). They are hash-based and need no
trusted setup. The design record is in `docs/security/pq-hardening-plan.md` (Phase 5 decisions,
Phase 5 shape-b design, Phase 5 record) and the prototype report in
`docs/security/p5-stark-spike.md`.

## Proof system

| Parameter | Value |
| --- | --- |
| Prover | `p3-uni-stark` 0.8.0 with `HidingFriPcs` (zero-knowledge mode) |
| Field | KoalaBear, `p = 2^31 - 2^24 + 1`; challenges in its degree-5 extension |
| Commitments and Fiat-Shamir | Keccak-256 Merkle trees with salted leaves; Keccak-256 challenger |
| FRI | blowup 32 (`log_blowup = 5`), 50 queries, arity 2, final polynomial of length 1 |
| Grinding | 16 bits of proof-of-work on queries, 10 bits on the batching step |
| Security | at least 128 bits of proven (not only conjectured) soundness, checked by a test with Plonky3's own calculator (`crates/grid-proof-stark/src/security.rs`) |
| Proof encoding | postcard |

Zero-knowledge conditions the code keeps: salted Merkle commitments; the salt and blinding RNGs
are seeded from the OS and a fresh configuration is built for every proof; each commitment is
opened only once; the trace height covers the hiding budget
(`max(used rows, 2 × (queries + 5 × 2))`, rounded up to a power of two, so 128 rows for both
buckets). The types do not enforce hiding; these conditions are review items.

Robustness: proof bytes are bounded before decoding; the AIR is built from public data (the
bucket and the program's layout), never from the proof; a panic in the upstream prover or
verifier is caught and counts as an error or a rejection.

The transcript starts from a domain separator, so a proof for one statement, layout, bucket,
version or parameter set never verifies under another:

```text
shape: "GRID/stark-shape/v2" || u64 LE len || schema_hash || blocks, extension degree, FRI and
       grinding parameters (each u64 LE)
spend: "GRID/stark-spend/v1" || FRI and grinding parameters || outputs_binding
```

## Shape proof

### Cipher

Encrypted entries of STARK programs use a Poseidon2 keyed duplex over KoalaBear, with the
library's published width-24 permutation `P` (rate 12, capacity 12). It is in
`crates/grid-proof-stark/src/cipher.rs`; the same input-building functions feed encryption, the
zode's hash and the proof trace.

Inputs:

- `key`: 12 elements. The 32-byte SectorKey is expanded with HKDF-SHA-512 (no salt,
  `info = "grid/stark-shape/key/v1"`) into 12 × 8 bytes, each reduced modulo `p`.
- `nonce`: 8 random elements, public (it is part of the blob).
- `program`: the 32-byte program id, packed 3 bytes per element into 11 elements.
- `sector`: `SHA-256("grid/stark-shape/sector-id/v1" || sector_id)`, packed the same way. This
  binds a sector id of any length.
- `n`: the bucket's block count; `VERSION = 1`; domain tags `ENC = 0x454e43`, `HSH = 0x485348`.

Encryption:

```text
s = [key (12) | nonce (8), ENC, n, VERSION, 0];  s = P(s)
rate += program;  s = P(s)
rate += sector;   s = P(s)
for each 12-element plaintext block pt:  ct = rate + pt;  rate = ct;  s = P(s)
tag = rate after the last block (12 elements)
```

Ciphertext hash (the public binding anchor, 12 elements = 48 bytes):

```text
s = [nonce (8), 0 (4) | HSH, n, VERSION, 0 (9)];  s = P(s)
for x in program, sector, each ciphertext block, tag:  rate += x;  s = P(s)
digest = final rate
```

Decryption recomputes the duplex and compares the tag in constant time.

### Buckets and padding

The plaintext is `[len, c0, c1, ..., 0, 0, ...]`: one length element, then the content packed 3
little-endian bytes per element, then zero elements up to the bucket.

| Bucket | Blocks | Plaintext elements | Content capacity | Blob size | `size_bucket` |
| --- | --- | --- | --- | --- | --- |
| 1 KB | 29 | 348 | 1,041 bytes | 1,472 bytes | `1024` |
| 4 KB | 114 | 1,368 | 4,101 bytes | 5,552 bytes | `4096` |

The blob is `nonce || ciphertext || tag`, each element 4 little-endian bytes. Its length names
the bucket; an element that is not canonical (`>= p`) is rejected.

### Statement

For a bucket with `n` blocks and public values `program (11) || sector (11) ||
ciphertext_hash (12)`, the prover knows a key and a plaintext such that:

1. the ciphertext and tag are the encryption above of that plaintext under the key, the nonce,
   and the program and sector elements;
2. the ciphertext hash of `(nonce, program, sector, ciphertext, tag)` is `ciphertext_hash`;
3. the padding is well formed: the length element is at most the bucket's capacity, every
   plaintext element is below `2^24` (24 bit columns per element), the content occupies exactly
   `len` bytes, and every byte and element after it is zero;
4. with a layout (below): the plaintext is a record of the program's fixed layout.

### Fixed layouts (schema conformance)

A program that wants proved schema conformance declares a `FixedLayout`
(`crates/grid-core/src/fixed_layout.rs`). Its encrypted entries carry the record in that layout,
not as CBOR. Public entries stay CBOR and are checked by `FieldSchema::validate_cbor` instead.

- The record is a sequence of 24-bit elements in rows of 12 (one duplex block). Row 0 holds the
  length header and 11 reserved zero elements. The layout fills the whole bucket, so its length
  header is the constant `3 × (12 × blocks − 1)`.
- Every field starts on its own row; unused slots are zero.
- Field kinds:

  | Kind | Schema type | Row content |
  | --- | --- | --- |
  | `U64` | unsigned integer | 3 limbs of 24, 24 and 16 bits |
  | `Bool` | bool | 1 element in {0, 1} |
  | `Bytes(rows)`, `Text(rows)` | byte string, text string | a length element, then the data over `rows` rows |

  Arrays, maps and null are not supported.
- An optional field starts its row with a presence element in {0, 1}; when it is 0, every other
  element of the field is 0.
- A variable field declares its size in rows and holds at most `3 × (12 × rows − 1 − presence)`
  bytes. The last field may be `Rest`, taking every row left in the bucket, so a layout
  instantiates per bucket and the prover uses the smallest bucket the record fits.
- `schema_hash = SHA-256("grid/fixed-layout/v1" || canonical CBOR of the layout)`. It is the
  proof's `schema_hash` and is absorbed into the transcript separator.

The AIR enforces, per plaintext slot: 24 boolean bit columns summing to the element; three
"byte k is zero" flags consistent with the bits; byte allowances fixed by the layout (U64 limbs 3,
3 and 2 bytes; reserved and unused slots 0; Bool and presence slots 1 byte with only bit 0 free);
presence implications; and for variable fields a running count of allowed bytes that must equal
the length element on the field's last row, with allowed bytes forming a prefix, so no byte
follows the field and no length exceeds the capacity.

Interlink v2 uses `InterlinkDescriptor::fixed_layout()`: `timestamp_ms: U64`,
`channel_id: Bytes(2 rows, 69 B)`, `sender_did: Text(2 rows, 69 B)`, `content: Text(Rest)`
(789 bytes in the 1 KB bucket, 3,849 bytes in the 4 KB bucket).

Programs with a STARK proof system and no layout keep the statement without item 4 and an empty
`schema_hash`; every element is still range-checked.

### ShapeProof on the wire

| Field | Content |
| --- | --- |
| `proof_system` | `Stark` |
| `ciphertext_hash` | 48 bytes |
| `proof_bytes` | postcard-encoded proof, at most 400 KiB (`MAX_SHAPE_PROOF_BYTES`) |
| `schema_hash` | the layout hash (32 bytes), or empty without a layout |
| `size_bucket` | `1024` or `4096` |

Zodes verify on ingest and store the proof with `proof_bytes` emptied.

### Verification

`StarkShapeVerifier::check` (`crates/grid-proof-stark/src/verifier.rs`) rebuilds every public
value from the append and the program's rules:

1. `proof_system` must be `Stark` and `proof_bytes` at most 400 KiB.
2. `schema_hash` must equal the hash of the layout in the program's rules (empty without one).
3. The bucket comes from the blob length; `size_bucket` must match it.
4. The zode computes the ciphertext hash of the blob under the request's program and sector and
   compares it with `ciphertext_hash` in constant time.
5. The proof is decoded and verified against the AIR of that bucket (and layout) with the
   recomputed public values.

A program whose rules require no proof refuses any proof (`InvalidPayload`); a proof claiming
another system than the program requires is rejected.

### What the shape proof shows and does not show

It shows that the entry is a well-formed, padded encryption under some key the prover knows,
bound to this program and sector, and, with a layout, that the plaintext is a record of the
program's layout.

It does not show:

- who holds the key, or that it is the channel's key: a writer can encrypt under any key, and
  readers who hold the channel key detect that when decryption fails. Authorship comes from the
  writer signature, not the proof;
- that `Text` fields are valid UTF-8 (readers check it when decoding);
- any rule beyond type and length, such as `sender_did` being a DID or matching the writer
  (readers check the writer against `sender_did`);
- freshness, ordering or uniqueness of entries.

### Measurements

Release build on a laptop-class 4-core VM (Phase 5 record):

| Proof | Size | Prove | Verify |
| --- | --- | --- | --- |
| Shape without layout columns (531 columns) | 240-248 KiB | 90-115 ms | 35-42 ms |
| Shape with range and layout columns (857 columns), 1 KB and 4 KB | 320-326 KiB | 105-150 ms | 33-36 ms |
| Zephyr spend (362 columns) | 202-206 KiB | 60-75 ms | 20-23 ms |

## Zephyr spend proof

`grid_proof_stark::spend` proves a spend of one input note into two output notes.

Definitions: `H_D` is a Poseidon2-24 sponge (rate 12, capacity 12) whose capacity starts as
`[D, VERSION = 1, 0, ...]`, with domains `PKY`, `NOT` and `NUL`. Digests are the 12-element rate,
48 bytes. A note is `(value u64, owner pk, blinding r of 8 elements)`. The spend secret `s` is
expanded from a spend key with HKDF-SHA-512 (`info = "grid/zephyr/spend-key/v1"`).

Public values: `C_in || N || C_0 || C_1` (4 × 12 elements), plus `outputs_binding` in the
transcript separator, where

```text
outputs_binding = SHA-256("grid/zephyr/outputs/v1" || u64 LE count ||
                          for each output: commitment || u64 LE len || encrypted_data)
```

Statement: the prover knows `s`, the input note `(v_in, r_in)` and the output notes
`(v_i, pk_i, r_i)` such that

- `pk = H_PK(s)`;
- `C_in = H_NOTE([v_in limbs, r_in], pk)`;
- `N = H_NULL(s, C_in)`;
- `C_i = H_NOTE([v_i limbs, r_i], pk_i)` for both outputs;
- every value is a u64 as four bit-decomposed 16-bit limbs, and `v_in = v_0 + v_1` exactly,
  limb by limb with boolean carries (no wraparound).

The trace uses one permutation per row (9 rows). The public values are the transaction's own
`input_commitment`, `nullifier` and output commitments; nothing public is taken from the proof.

Checks in Zephyr (`crates/grid-services/zephyr/src/proof.rs`): every spend is verified at ingest
(on a blocking thread) and every transaction of a proposal is verified again, with a bounded cache
of verified transactions; the mempool keeps at most one spend per nullifier. A transaction without
a valid proof never enters the mempool or a block. `skip_proof_verification` defaults to `false`
and works only in builds with the `test-skip-proof-verification` feature; otherwise the service
refuses to start. A proposal holds at most 8 transactions by default (`max_block_size`), about
1.7 MiB of proofs, which fits the 2 MiB gossip limit.

Not proved and not checked:

- that `C_in` is a note that was ever created: there is no commitment set or membership proof, so
  the statement shows only that the spender knows an opening of `C_in`;
- that `encrypted_data` is an encryption of the output note for its recipient; it is only bound
  to the proof;
- that `H_PK`, a single permutation, and the sponge padding conventions are adequate; both are
  listed for review.

Spend keys and notes are library-level only; no wallet or client uses them yet.

## Review items

- The keyed-duplex cipher and its use as an AEAD.
- The layout AIR (bit columns, byte flags, field length accounting).
- The spend AIR, including the single-permutation `H_PK` and the sponge padding.
- The hiding conditions listed under [Proof system](#proof-system).
