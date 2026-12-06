# zid

Post-quantum-only identity keys for the grid (v0.3).

zid 0.3 drops every classical algorithm. Identity and machine keys sign with
**ML-DSA-87** (FIPS 204), machines receive shared secrets with **ML-KEM-1024**
(FIPS 203), and all keys are derived from one 256-bit `NeuralKey` with
**HKDF-SHA-512** under `zid:v2:` labels, so no v0.3 key can equal a key from
the v0.2 Ed25519/X25519 hybrid scheme. Keys are named by `did:zid:`
fingerprint DIDs. There is no Ed25519, X25519 or `did:key` support.

## Terms

- **NeuralKey**: 32-byte root secret. Zeroized on drop; `to_bytes` returns a
  `Zeroizing` buffer. `validate_entropy` rejects obviously broken randomness.
- **IdentitySigningKey / IdentityVerifyingKey**: ML-DSA-87 identity key pair.
- **MachineKeyPair / MachinePublicKey**: ML-DSA-87 signing key plus ML-KEM-1024
  decapsulation key, with `MachineKeyCapabilities` bitflags and an `epoch`
  rotation counter.
- **Fingerprint / DID**: `SHA3-256("zid:fingerprint:v2" || 0x01 || ML-DSA-87 vk)`,
  written as `did:zid:<base58btc of the 32 bytes>`. A DID names a key; the full
  key travels separately and is checked against the DID in constant time.
- **ShamirShare**: threshold share of the NeuralKey (feature `shamir`, on by
  default). Shares and reconstructed secrets are zeroized on drop.

## Derivation

```text
NeuralKey
├── HKDF-SHA-512("zid:v2:identity" || identity_id)            → ML-DSA-87 seed (32 B)
└── HKDF-SHA-512("zid:v2:machine" || identity_id || machine_id || epoch BE) → machine seed
    ├── HKDF-SHA-512("zid:v2:machine:sign" || machine_id)      → ML-DSA-87 seed (32 B)
    └── HKDF-SHA-512("zid:v2:machine:kem"  || machine_id)      → ML-KEM-1024 seed d||z (64 B)
```

## Encodings

All encodings start with an algorithm or version byte and decode strictly
(unknown identifiers and wrong lengths are errors).

| Type | Layout | Length |
|------|--------|--------|
| `Signature` | `0x01` (ML-DSA-87) `\|\|` signature | 4 628 |
| `IdentityVerifyingKey` | `0x01` `\|\|` ML-DSA-87 vk | 2 593 |
| `MachinePublicKey` | `0x01` (version) `\|\|` ML-DSA-87 vk (2 592) `\|\|` ML-KEM-1024 ek (1 568) `\|\|` capabilities u32 LE `\|\|` epoch u64 LE | 4 173 |
| `EncapBundle` | `0x01` (ML-KEM-1024) `\|\|` ciphertext | 1 569 |
| `ShamirShare` | index (1..=255) `\|\|` share bytes | variable |

Signing is hedged (randomized ML-DSA with an empty context). Encapsulation is
anonymous: authenticate the sender separately, for example by signing the
bundle. ML-KEM decapsulation uses implicit rejection, so a bundle for another
key yields an unrelated secret instead of an error; authenticate what you
derive from it.

## Usage

```rust,ignore
use zid::*;

let nk = NeuralKey::generate(&mut rand::thread_rng());
let identity = derive_identity_signing_key(&nk, IdentityId::new([1; 16]))?;
let sig = identity.sign(b"hello")?;
identity.verifying_key().verify(b"hello", &sig)?;

let machine = derive_machine_keypair(
    &nk,
    IdentityId::new([1; 16]),
    MachineId::new([2; 16]),
    0,
    MachineKeyCapabilities::FULL_DEVICE,
)?;
let (secret, bundle) = machine.public_key().encapsulate()?;
assert_eq!(machine.decapsulate(&bundle)?.as_bytes(), secret.as_bytes());
```

## Features

- `serde` (default): serde support for `Signature` and `MachineKeyCapabilities`.
- `shamir` (default): Shamir splitting and the shares API.
- `testkit`: seed-based derivation helpers for tests; enable it only from
  `[dev-dependencies]`.
