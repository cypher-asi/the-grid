# The Grid v0.1.0 — Crypto (client-side encryption)

## Purpose

The `grid-crypto` crate provides client-side encryption for sector payloads. The Grid is **encrypted-by-default**: only ciphertext exists at rest and on the wire; Zodes never see plaintext. Encryption and decryption are performed by the client (SDK); the Zode only stores and serves opaque bytes.

## Properties

- **Ciphertext-only at rest:** Zode stores and serves ciphertext. No key material is stored on the Zode.
- **Client encrypts before upload:** SDK (or client using the crate) encrypts the sector payload before sending a StoreRequest.
- **Key hierarchy:** Key derivation is rooted in `zid` (`crates/zid`), a PQ-only key crate. `grid-crypto` depends on `zid` for `MachineKeyPair`, `MachinePublicKey`, ML-KEM-1024 encapsulation and ML-DSA-87 signatures.

## Key hierarchy

All keys derive from a **NeuralKey** (256-bit root secret) via HKDF-SHA-512 under `zid:v2:` labels. The full hierarchy is defined in the `zid` crate; `grid-crypto` consumes the derived Machine Key Pairs.

```
NeuralKey (256-bit CSPRNG)
  │
  ├── IdentitySigningKey  (ML-DSA-87, via HKDF)
  │     Derived with: identity_id ([u8; 16])
  │     → IdentityVerifyingKey  (public half, via .verifying_key())
  │
  └── MachineKeyPair  (per device, per epoch)
        Derived with: identity_id, machine_id ([u8; 16]), epoch (u64), capabilities
        → MachinePublicKey  (public half, via .public_key())
        │
        ├── ML-DSA-87     — signing (FIPS 204)
        └── ML-KEM-1024   — key encapsulation (FIPS 203)
```

There is no classical (elliptic-curve) key and no hybrid mode.

### Derivation parameters

| Key type | Required parameters | Description |
|----------|-------------------|-------------|
| `IdentitySigningKey` | `identity_id: IdentityId` | Unique identity identifier; same NeuralKey + identity_id always yields the same signing key. |
| `MachineKeyPair` | `identity_id: IdentityId`, `machine_id: MachineId`, `epoch: u64`, `capabilities: MachineKeyCapabilities` | Per-device key set; epoch enables key rotation without changing machine_id. |

### MachineKeyCapabilities

Machine keys carry a `u32` bitflag describing what the machine is authorized to do (`AUTHENTICATE`, `SIGN`, `ENCRYPT`, `SVK_UNWRAP`, `MLS_MESSAGING`, `VAULT_OPERATIONS`, `STORE`, `FETCH`, plus preset combinations; see `crates/zid/src/keys/capabilities.rs`).

Capabilities are stored alongside the key pair and included in the public key encoding. They are metadata (not enforced cryptographically); enforcement is at the application/policy layer.

### Two-level machine key derivation

Machine key derivation is a two-level HKDF-SHA-512 process (`salt = None`):

1. **Machine seed:** `HKDF(ikm = NeuralKey, info = "zid:v2:machine" || identity_id || machine_id || epoch_be)` → 32 bytes.
2. **Per-algorithm seeds** from the machine seed:
   - ML-DSA-87 seed (32 bytes): `info = "zid:v2:machine:sign" || machine_id`
   - ML-KEM-1024 seed (64 bytes, `d || z`): `info = "zid:v2:machine:kem" || machine_id`

The identity signing key seed is `HKDF(ikm = NeuralKey, info = "zid:v2:identity" || identity_id)`. Seeds and intermediate outputs are zeroized after use.

## Sector encryption

### Algorithm

- **Cipher:** XChaCha20-Poly1305 (AEAD)
- **Nonce:** 192-bit, randomly generated per encryption, prepended to ciphertext
- **AAD:** `program_id || sector_id` — binds ciphertext to its sector and program
- **SectorKey:** Random 256-bit symmetric key, generated via CSPRNG when the sector is created

### Scheme: random SectorKey + recipient wrapping

Every sector uses the same pattern regardless of the number of owners:

1. **Generate** a random 256-bit SectorKey (CSPRNG) when the sector is created
2. **Wrap** the SectorKey to each recipient with a signed key-envelope entry (see [Key wrapping](#key-wrapping))
3. **Store** the wrapped key(s) alongside the sector as a `KeyEnvelope`
4. **To share later:** wrap the same SectorKey to additional recipients and append to the envelope — the sector ciphertext is untouched

Single-owner is just one wrapped key (to your own machine key). Sharing means adding more wrapped copies of the same SectorKey. No re-encryption of the sector payload is ever needed.

```mermaid
flowchart TB
    SK["SectorKey (random 256-bit)"]
    AEAD["XChaCha20-Poly1305"]
    CT["Sector Ciphertext"]

    SK --> AEAD --> CT

    subgraph wrap ["KeyEnvelopeEntry (per recipient, suite 1)"]
        KEM["ML-KEM-1024 shared secret"]
        WK["wrap_key = HKDF-SHA-512(shared secret, sector context)"]
        WSK["Wrapped SectorKey"]
        SIG["ML-DSA-87 signature by sender"]
        KEM --> WK --> WSK --> SIG
    end

    SK --> wrap
```

### Key wrapping

Envelope suite 1 (`ENVELOPE_SUITE_V2`) is ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-512 + XChaCha20-Poly1305 (`crates/grid-crypto/src/wrap.rs`):

1. The sender encapsulates a fresh shared secret to the recipient's ML-KEM-1024 key.
2. `wrap_key = HKDF-SHA-512(salt = "grid:sector-key-wrap:v2", ikm = shared secret, info = program_id || sector_id || recipient || sender || kem_ciphertext)`.
3. The SectorKey is sealed with XChaCha20-Poly1305 under a random nonce and AAD `suite || program_id || sector_id || recipient || sender`.
4. The sender signs the entry (domain `"grid:key-envelope:v2"`, every field length-prefixed) with its ML-DSA-87 machine key. ML-KEM gives no sender authentication, so the signature is what tells the recipient who wrapped the key.

Unwrapping checks the suite, both fingerprints (constant time), the field lengths and the signature before it decapsulates. Every failure is an error.

### KeyEnvelope

Stored alongside sector ciphertext (or in a dedicated key-envelope block):

```rust
pub struct KeyEnvelope {
    pub entries: Vec<KeyEnvelopeEntry>,
}

pub struct KeyEnvelopeEntry {
    pub suite: u8,               // 1 = ML-KEM-1024 + ML-DSA-87
    pub recipient: [u8; 32],     // fingerprint of the recipient machine key
    pub sender: [u8; 32],        // fingerprint of the sender machine key
    pub kem_ciphertext: Vec<u8>, // encoded EncapBundle (1 + 1,568 B)
    pub wrapped_key: Vec<u8>,    // nonce (24) || encrypted SectorKey (32) || tag (16)
    pub signature: Vec<u8>,      // encoded ML-DSA-87 Signature (1 + 4,627 B)
}
```

Each entry is about 6.3 KB, dominated by the signature and the KEM ciphertext. The recipient needs the sender's `MachinePublicKey` (named by the `sender` fingerprint) to verify the signature and unwrap.

### Granting and revoking access

- **Granting access** to a new recipient = create a new `KeyEnvelopeEntry` for their public key and append it. Any current holder of the SectorKey can do this. No change to the sector ciphertext.
- **Revoking access** = rotate the SectorKey: generate a new one, re-encrypt the sector, create a fresh `KeyEnvelope` with only the remaining recipients. This is an explicit operation, not automatic.

## DID encoding

A DID is `did:zid:` followed by the base58btc encoding of a 32-byte SHA3-256 **fingerprint** of the ML-DSA-87 verifying key (domain `"zid:fingerprint:v2"` and the algorithm id are hashed in). Identity and machine keys use the same scheme:

- **Encode:** `IdentityVerifyingKey::did()`, `MachinePublicKey::did()`, `Fingerprint::to_did()`
- **Decode:** `Fingerprint::from_did(did)` parses strictly (prefix, exactly 32 bytes, canonical base58)
- **Match:** `Fingerprint::matches_did` / `IdentityVerifyingKey::matches_did` compare in constant time

A DID does not contain the key. The full verifying key is published where it is needed: ZID records carry `owner_key` (checked with `ZidMessage::verify_owner`), and envelope entries name keys by fingerprint.

## Message authenticity

Interlink `ZMessage` and ZID `ZidMessage` payloads carry no inner signature: they are padded into Groth16 proof buckets of at most 4 KB, and an ML-DSA-87 signature is 4,627 bytes. Authenticity comes from the ML-DSA-87 writer signature that every sector append carries outside the ciphertext (PQ Phase 3, p3-write-auth). There is no Ed25519 or other classical fallback.

## Interfaces

### SectorKey

```rust
pub struct SectorKey([u8; 32]); // Zeroize + ZeroizeOnDrop

SectorKey::generate() -> SectorKey
```

### Encrypt / Decrypt

```rust
pub fn encrypt_sector(
    plaintext: &[u8],
    key: &SectorKey,
    aad: &[u8],                 // program_id || sector_id
) -> Result<Vec<u8>, CryptoError>;   // nonce (24) || ciphertext || tag (16)

pub fn decrypt_sector(
    sealed: &[u8],
    key: &SectorKey,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError>;
```

### Key wrapping

```rust
pub fn wrap_sector_key(
    sector_key: &SectorKey,
    sender: &MachineKeyPair,
    recipient_public: &MachinePublicKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<KeyEnvelopeEntry, CryptoError>;

pub fn unwrap_sector_key(
    entry: &KeyEnvelopeEntry,
    recipient: &MachineKeyPair,
    sender_public: &MachinePublicKey,   // the key named by entry.sender
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SectorKey, CryptoError>;
```

### zid types and functions (implemented)

These are the `zid` primitives used by `grid-crypto` and `grid-sdk`. All types listed here are publicly exported from the `zid` crate (`crates/zid`). Every encoding starts with an algorithm or version byte and decodes strictly; secret material zeroizes on drop.

#### NeuralKey

```rust
pub struct NeuralKey([u8; 32]); // zeroizes on drop

impl NeuralKey {
    pub fn generate(rng: &mut (impl RngCore + CryptoRng)) -> Self;
    pub fn from_bytes(bytes: [u8; 32]) -> Self;
}
```

#### Top-level derivation functions

```rust
pub fn derive_identity_signing_key(
    nk: &NeuralKey,
    identity_id: IdentityId,
) -> Result<IdentitySigningKey, CryptoError>;

pub fn derive_machine_keypair(
    nk: &NeuralKey,
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
) -> Result<MachineKeyPair, CryptoError>;
```

#### Signing and verification

```rust
pub struct Signature; // algorithm id || ML-DSA-87 signature (1 + 4,627 B)

impl Signature {
    pub fn algorithm(&self) -> SignatureAlgorithm;
    pub fn to_bytes(&self) -> Vec<u8>;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
}

impl IdentitySigningKey {
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError>;
    pub fn verifying_key(&self) -> IdentityVerifyingKey;
    pub fn did(&self) -> String;
}

impl IdentityVerifyingKey {
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError>;
    pub fn fingerprint(&self) -> Fingerprint;
    pub fn did(&self) -> String;
    pub fn to_bytes(&self) -> Vec<u8>;   // algorithm id || ML-DSA-87 key (1 + 2,592 B)
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
}

impl MachineKeyPair {
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError>;
    pub fn public_key(&self) -> MachinePublicKey;
    pub fn capabilities(&self) -> MachineKeyCapabilities;
    pub fn epoch(&self) -> u64;
}

impl MachinePublicKey {
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError>;
    pub fn fingerprint(&self) -> Fingerprint;
    pub fn did(&self) -> String;
    pub fn to_bytes(&self) -> Vec<u8>;   // version || ML-DSA-87 vk || ML-KEM-1024 ek || caps || epoch
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
    pub fn capabilities(&self) -> MachineKeyCapabilities;
    pub fn epoch(&self) -> u64;
}
```

ML-DSA-87 signing is hedged (randomized).

#### Encapsulation

```rust
impl MachinePublicKey {
    // Encapsulate a fresh shared secret to this (recipient) key.
    pub fn encapsulate(&self) -> Result<(SharedSecret, EncapBundle), CryptoError>;
}

impl MachineKeyPair {
    pub fn decapsulate(&self, bundle: &EncapBundle) -> Result<SharedSecret, CryptoError>;
}

pub struct EncapBundle; // KEM algorithm id || ML-KEM-1024 ciphertext (1 + 1,568 B)

pub struct SharedSecret([u8; 32]); // zeroizes on drop
```

ML-KEM gives no sender authentication; key envelopes add an ML-DSA-87 signature for that.

#### DID encoding

```rust
pub struct Fingerprint([u8; 32]); // constant-time equality

impl Fingerprint {
    pub fn to_did(&self) -> String;                              // "did:zid:" + base58btc
    pub fn from_did(did: &str) -> Result<Self, CryptoError>;
    pub fn matches_did(&self, did: &str) -> Result<(), CryptoError>;
}
```

#### CryptoError

`zid::CryptoError` covers HKDF failure, missing OS randomness, signing and verification failure, unknown algorithm ids, invalid lengths and encodings, invalid DIDs, fingerprint mismatch, Shamir failures and weak NeuralKey entropy. `grid_crypto::CryptoError` adds AEAD, padding and envelope errors (`UnsupportedSuite`, `EnvelopeKeyMismatch`, `EnvelopeSignatureInvalid`, `MalformedEnvelope`).

## Diagrams

### Encrypt flow

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Plaintext
    Plaintext --> SectorKey: generate or unwrap
    SectorKey --> Encrypt: XChaCha20-Poly1305 + AAD
    Encrypt --> Ciphertext: nonce || ct || tag
    Ciphertext --> [*]
```

### Decrypt flow

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Ciphertext
    Ciphertext --> UnwrapKey: KeyEnvelope + MachineKeyPair
    UnwrapKey --> SectorKey
    SectorKey --> Decrypt: XChaCha20-Poly1305 + AAD
    Decrypt --> Plaintext
    Plaintext --> [*]
```

## Implementation

- **Crate:** `grid-crypto`. Deps: `zid`, `grid-core`.
- **Use only in:** SDK and client code. Zode does **not** use this crate for payload crypto.
- **Algorithm:** XChaCha20-Poly1305 for sector encryption and key wrapping. ML-KEM-1024 for key agreement, ML-DSA-87 for envelope signatures (suite 1).
- **Wrapping:** encapsulation is in `zid`; sector-context-bound wrapping and the entry signature are in `grid-crypto`.
- **Errors:** `CryptoError` for decryption failure, invalid length, etc.; do not leak key material.
