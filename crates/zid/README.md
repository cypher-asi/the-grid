# zid

Post-quantum-only identity keys for the grid. Version 0.3 is a fork of the
upstream hybrid `zid` crate with every classical algorithm (Ed25519, X25519)
removed.

- **NeuralKey**: 256-bit root secret from OS randomness, entropy-checked,
  zeroized on drop.
- **Derivation**: HKDF-SHA-512 with `zid:v2:*` domain-separation labels. The
  NeuralKey derives an `IdentitySigningKey` per `IdentityId`, and a
  `MachineKeyPair` per (identity, machine, epoch).
- **Signing**: ML-DSA-87 (FIPS 204), hedged, empty context. A `Signature` is
  encoded as `alg_id || signature`.
- **Encapsulation**: ML-KEM-1024 (FIPS 203). An `EncapBundle` is encoded as
  `alg_id || ciphertext`, and a `MachinePublicKey` as
  `version || ML-DSA-87 vk || ML-KEM-1024 ek || caps (u32 LE) || epoch (u64 LE)`.
- **DIDs**: `did:zid:<base58(SHA3-256("zid:fingerprint:v2" || alg_id || vk))>`.
  Parsing accepts only the canonical encoding.
- **Shamir** (default `shamir` feature): split the NeuralKey into t-of-n
  shares. You can sign or derive machine keys from the shares; the secret is
  reconstructed only for that call and then zeroized.

Every decoder is strict: an unknown tag or version, a wrong length, or a
non-canonical encoding is an error.

## Features

| Feature   | Default | Description                                              |
|-----------|---------|----------------------------------------------------------|
| `serde`   | yes     | Serde support for `Signature`, IDs and capabilities      |
| `shamir`  | yes     | Shamir sharing and the threshold API                     |
| `testkit` | no      | Deterministic derivation from raw seeds (tests only)     |

## Example

```rust
use zid::{derive_identity_signing_key, IdentityId, NeuralKey};

let nk = NeuralKey::generate()?;
let sk = derive_identity_signing_key(&nk, IdentityId::new([1; 16]))?;
let sig = sk.sign(b"hello")?;
sk.verifying_key().verify(b"hello", &sig)?;
assert!(sk.did().starts_with("did:zid:"));
# Ok::<(), zid::CryptoError>(())
```
