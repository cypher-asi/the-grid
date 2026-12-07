# Cryptography (v0.3.0)

This document records the v0.3 protocol. For current writes and migration reads, see [ZID compatibility](../../zid-compatibility.md).

This document specifies the keys, encodings and constructions the GRID uses outside the
transport. The transport (handshake, records, channel envelopes, peer records) is in
[z2z.md](z2z.md); shape proofs and spend proofs are in [proofs.md](proofs.md). The code is the
reference: [standalone ZID](https://github.com/cypher-asi/zid), `crates/grid-crypto`, `crates/grid-core/src/writer.rs`,
`crates/grid-net/src/identity.rs` and `crates/zode-bin/src/vault/`.

## Principles

- Post-quantum only. Signatures are ML-DSA-87 (FIPS 204) and key agreement is ML-KEM-1024
  (FIPS 203). There is no classical algorithm and no hybrid mode.
- Symmetric primitives: SHA-256, SHA3-256, SHA-512, HKDF-SHA-512 (HKDF-SHA-256 only for sector
  id derivation), XChaCha20-Poly1305, ChaCha20-Poly1305 (z2z records) and Argon2id.
- Every encoded signature, key, encapsulation and envelope carries an algorithm or suite byte.
- Decoding is strict: unknown tags, wrong lengths, non-canonical keys and trailing bytes are
  rejected. CBOR is decoded with `decode_canonical`, which rejects non-canonical encodings and
  trailing bytes.
- Ids, hashes, tags and fingerprints are compared in constant time. Seeds, keys and shared
  secrets are zeroized after use.
- Libraries: RustCrypto `ml-dsa =0.1.2` (contains the RUSTSEC-2025-0144 fix) and
  `ml-kem =0.3.4`, pinned exactly. They have not been independently audited.

## Algorithm identifiers

| Value | Where | Meaning |
| --- | --- | --- |
| `1` | `SignatureAlgorithm` | ML-DSA-87, hedged signing, empty context |
| `1` | `KemAlgorithm` | ML-KEM-1024 |
| `1` | `MachinePublicKey` version | ML-DSA-87 key, ML-KEM-1024 key, capabilities, epoch |
| `1` | `KeyEnvelopeEntry.suite` | ML-KEM-1024 + HKDF-SHA-512 + XChaCha20-Poly1305 + ML-DSA-87 |
| `1` | z2z `SUITE_V1` | see [z2z.md](z2z.md) |
| `3` | vault format version | see [Vault](#vault-v3) |

## Root key and derivation (zid)

Every user key derives from a **NeuralKey**: 32 bytes from the OS RNG, checked for obvious
entropy failures and redrawn if a sample fails. All derivation is HKDF-SHA-512 with no salt; the
info strings are:

| Output | Input key | Info |
| --- | --- | --- |
| identity seed (32 B) | NeuralKey | `"zid:v2:identity" \|\| identity_id (16)` |
| machine seed (32 B) | NeuralKey | `"zid:v2:machine" \|\| identity_id (16) \|\| machine_id (16) \|\| epoch (u64 BE)` |
| machine signing seed (32 B) | machine seed | `"zid:v2:machine:sign" \|\| machine_id` |
| machine KEM seed (64 B, `d \|\| z`) | machine seed | `"zid:v2:machine:kem" \|\| machine_id` |

- An **IdentitySigningKey** is the ML-DSA-87 key generated from the identity seed.
- A **MachineKeyPair** holds an ML-DSA-87 key (from the signing seed), an ML-KEM-1024 key (from
  `d || z`), a capability bitmask and an epoch.

Capability bits (`MachineKeyCapabilities`, u32) are metadata; applications enforce them:

| Bit | Name | Bit | Name |
| --- | --- | --- | --- |
| `0x01` | AUTHENTICATE | `0x10` | MLS_MESSAGING |
| `0x02` | SIGN | `0x20` | VAULT_OPERATIONS |
| `0x04` | ENCRYPT | `0x40` | STORE |
| `0x08` | SVK_UNWRAP | `0x80` | FETCH |

## Encodings

| Type | Encoding | Length |
| --- | --- | --- |
| `Signature` | `alg (1) \|\| ML-DSA-87 signature (4627)` | 4,628 |
| `IdentityVerifyingKey` | `alg (1) \|\| ML-DSA-87 verifying key (2592)` | 2,593 |
| `MachinePublicKey` | `version (1) \|\| ML-DSA-87 key (2592) \|\| ML-KEM-1024 key (1568) \|\| capabilities (u32 LE) \|\| epoch (u64 LE)` | 4,173 |
| `EncapBundle` | `alg (1) \|\| ML-KEM-1024 ciphertext (1568)` | 1,569 |

z2z uses the raw forms (2,592-byte keys and 4,627-byte signatures, no tag); see
[z2z.md](z2z.md).

Signing is hedged ML-DSA-87 with OS randomness and the empty context string.

## Fingerprints and DIDs

```text
fingerprint = SHA3-256("zid:fingerprint:v2" || 0x01 || ML-DSA-87 verifying key (2592))
did         = "did:zid:" || base58btc(fingerprint)
```

- The fingerprint of a machine key is the fingerprint of its ML-DSA-87 half.
- A DID names a key but does not contain it. The full key travels where it is needed: in the
  ZID record (`owner_key`), in the writer signature of an append, in a channel key record
  (`creator_key`), and in the z2z handshake.
- `Fingerprint::from_did` decodes the base58 suffix to exactly 32 bytes and re-encodes it; any
  other spelling of the same bytes is rejected, so each fingerprint has exactly one DID.

## Node keys

A zode's network identity is a **NodeKey** (`crates/grid-net/src/identity.rs`): a 32-byte seed
from which the ML-DSA-87 key is generated. The node id is the fingerprint above, so a node id
equals the DID fingerprint of the same key.

- Display form: `Zx` followed by 64 lowercase hex characters. The prefix is display-only;
  addresses use the bare hex (`z2z://<64 hex>@host:port`).
- `zode-bin` keeps the seed in its vault. `zode-cli` and the SDK generate a fresh key at every
  start unless the caller passes one (`NetworkConfig::with_key`).
- The node key signs z2z handshakes, channel envelopes and peer records, Zephyr consensus
  messages, and the appends of in-process services (as a tagged writer key, so its writer
  fingerprint is the node id).

## Key encapsulation

`MachinePublicKey::encapsulate` runs ML-KEM-1024 encapsulation with 32 bytes of OS randomness and
returns the 32-byte shared secret and an `EncapBundle`. Decapsulation uses ML-KEM's implicit
rejection: a ciphertext made for another key gives an unrelated secret, not an error. The shared
secret is never used directly as a key; the envelope below derives the wrap key from it.

## Sector keys and entry encryption

A **SectorKey** is 32 bytes from the OS RNG. How an encrypted entry is sealed depends on the
program's proof system (see [sector-protocol.md](sector-protocol.md#program-rules)):

- **No proof system:** pad the content (below), then XChaCha20-Poly1305 with a random 24-byte
  nonce and associated data `program_id (32) || sector_id`. The entry is
  `nonce (24) || ciphertext || tag (16)`.
- **STARK:** the Poseidon2 keyed-duplex cipher over KoalaBear, keyed by the SectorKey expanded with
  HKDF-SHA-512 (`info = "grid/stark-shape/key/v1"`). Blob format, padding and buckets are in
  [proofs.md](proofs.md#cipher).

Padding for the XChaCha20-Poly1305 path is `content_len (u32 LE) || content || zeros` up to the
smallest bucket of 256 B, 512 B, 1 KB, 2 KB, 4 KB, 8 KB, 16 KB, 32 KB, 64 KB, 128 KB or 256 KB
that holds `4 + len`; above 256 KB, the next multiple of 256 KB.

## Key envelopes (suite 1)

A `KeyEnvelopeEntry` wraps a SectorKey to one recipient machine key
(`crates/grid-crypto/src/wrap.rs`).

| Field | Content |
| --- | --- |
| `suite` | `1` |
| `recipient` | fingerprint of the recipient machine key (32) |
| `sender` | fingerprint of the sender machine key (32) |
| `kem_ciphertext` | encoded `EncapBundle` to the recipient (1,569) |
| `wrapped_key` | `nonce (24) \|\| encrypted SectorKey (32) \|\| tag (16)` (72) |
| `signature` | encoded ML-DSA-87 `Signature` by the sender (4,628) |

Wrap:

1. `(ss, bundle) = encapsulate(recipient)`.
2. `wrap_key = HKDF-SHA-512(salt = "grid:sector-key-wrap:v2", ikm = ss,
   info = program_id || sector_id || recipient || sender || kem_ciphertext)`.
3. `wrapped_key = XChaCha20-Poly1305(wrap_key, random nonce, sector_key,
   aad = suite || program_id || sector_id || recipient || sender)`.
4. `signature = Sign(sender, "grid:key-envelope:v2" || suite || program_id || len || sector_id ||
   recipient || sender || len || kem_ciphertext || len || wrapped_key)`, lengths as u64 BE.

Unwrap checks, in order: the suite; that `recipient` and `sender` equal the fingerprints of the
caller's key and the expected sender's key (constant time); the field lengths; the signature.
Only then does it decapsulate and decrypt. Any failure rejects the envelope.

The signature replaces the sender authentication that a static Diffie-Hellman key used to give.
The program id and sector id bind an envelope to one sector.

### Interlink channel keys

An encrypted Interlink channel has a random SectorKey. The creator wraps it to every member,
itself included, and publishes a `ChannelKeyRecord { channel_id, key_epoch, creator_key,
envelopes }` as a **public** entry in the sector `SHA-256("interlink/channel-keys/" ||
channel_id)`. `creator_key` is the creator's encoded `MachinePublicKey`; its fingerprint must equal
the writer of the record's append. Envelopes are bound to the channel's encrypted sector id.
Opening the key fails for non-members and for envelopes not signed by the record's creator
(`crates/grid-programs/interlink/src/channel_keys.rs`).

## Writer signatures

Every append names a `ChannelMode` and carries a `WriterSignature { key, signature }`: the
writer's encoded `IdentityVerifyingKey` and an encoded ML-DSA-87 `Signature` over

```text
"grid:append:v1" || program_id (32) || mode (1) || u64 BE len || sector_id || u64 BE len || entry
```

`verify_append` decodes both strictly, verifies the signature and returns the writer's
fingerprint, which write policies compare against. Identity keys, machine keys (their ML-DSA-87
half) and node keys can all sign appends. Where writer signatures are required and how they are
checked is in [sector-protocol.md](sector-protocol.md#writer-signatures).

Messages carry no inner signature: an ML-DSA-87 signature (4,627 bytes) does not fit the 4 KB
proof bucket, so `ZMessage` and `ZidMessage` rely on the writer signature. Readers check that the
writer's DID equals the message's `sender_did` (Interlink) or `owner_did` (ZID).

## Sector id derivation

For sector ids that only key holders can compute (`grid_crypto::derive_sector_id`):

```text
derivation_key = HKDF-SHA-256(salt = "grid:sector:v1", ikm = secret, info = "grid:sector:derive-key:v1")
sector_id      = HKDF-SHA-256(salt = "grid:sector:v1", ikm = derivation_key, info = <application info>)
```

The derivation key is zeroized after use. The standard programs use hashed names instead
(see [sector-protocol.md](sector-protocol.md#standard-programs)).

## Zephyr consensus signatures

Proposals, votes and finality certificates are raw ML-DSA-87 signatures by the validator's node
key over `domain || block_hash`, with `domain` = `"zephyr:v1:proposal"` for proposals and
`"zephyr:v1:vote"` for votes. Certificates collect vote signatures and verify under the vote
domain. A validator id is the signer's node id, and every signature travels with the signer's
2,592-byte verifying key, whose fingerprint must equal the claimed id.

## Vault (v3)

`zode-bin` keeps the identity in an encrypted vault file (`crates/zode-bin/src/vault/`).

```text
"ZVLT" (4) || version 3 (1) || kdf id 1 (1) || m_cost_kib (u32 BE) || t_cost (u32 BE)
  || p_cost (u32 BE) || salt (16) || nonce (24) || XChaCha20-Poly1305 ciphertext
```

- KDF id 1 is Argon2id version 0x13. New vaults use 128 MiB, 3 passes and 1 lane. A file whose
  parameters lie outside 64 MiB to 4 GiB, 2 to 20 passes or 1 to 16 lanes is refused before
  Argon2 runs.
- The 58-byte header is the AEAD associated data, so any change to it fails decryption.
- The plaintext holds the 32-byte root key (NeuralKey), the identity id, machine id, epoch and
  capabilities, and the 32-byte node key seed. An all-zero seed means "not set yet"; unlock then
  generates one and seals it back.
- Passwords are held in zeroizing memory and cleared after use; the session keeps the derived
  key, not the password. Files are written owner-only (0600) through a temporary file and a
  rename; vault files over 1 MiB are refused.
- Version 1 and 2 files are refused with a message to recover from shares.

### Shamir shares

Shares are made only on export and used only for recovery: an export splits the root key into 5
shares with a threshold of 3, with fresh coefficients each time, so shares from different exports
do not combine. A share is serialized as `hex(index || share data)`. Shares are never written to
the vault.

## Other secrets

- **RPC token:** 32 bytes from the OS RNG (64 hex characters) unless the operator sets a key of at
  least 16 characters; written owner-only to `<data_dir>/rpc.token`. See
  [sector-protocol.md](sector-protocol.md#json-rpc).
- **Service tokens:** HMAC-SHA-256 under a 32-byte per-process key from the OS RNG
  (`crates/grid-service/src/registry.rs`).
