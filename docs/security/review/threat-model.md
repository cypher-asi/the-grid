# Threat model

This is the threat model for the independent review of z2z and the proof statements (PQ
hardening Phase 6, p6-review). It describes what the GRID protects, against whom, and where the
protection lives in the code. Background and the record of every change are in
[`../pq-hardening-plan.md`](../pq-hardening-plan.md).

## System in one paragraph

A **zode** stores append-only sector logs for programs (ZID identities, Interlink chat, Zephyr
consensus). Zodes talk over **z2z**, a post-quantum transport (`crates/z2z`,
[`spec`](../../spec/v0.3.0/z2z.md)): TCP, an ML-KEM-1024 + ML-DSA-87 handshake, ChaCha20-Poly1305
records, request/response, signed channels, peer exchange and an optional relay. Every sector
append carries a channel mode (encrypted or public) and an ML-DSA-87 **writer signature**.
Encrypted entries carry a **STARK shape proof** (`crates/grid-proof-stark`) that the ciphertext is
a well-formed encryption of a record with the program's layout, bound to the program and sector.
Clients are the desktop app (`zode-bin`), the CLI (`zode-cli`) and the SDK (`grid-sdk`); a local
JSON-RPC server is available on loopback.

## Assets

| Asset | Where | Property wanted |
| --- | --- | --- |
| Identity root key, node key seed | zode-bin vault (`crates/zode-bin/src/vault/`) | confidentiality |
| Channel and sector keys | memory; wrapped in key envelopes | confidentiality |
| Encrypted entries | zode storage, network | confidentiality, integrity |
| Public entries, ZID records | zode storage, network | integrity, authenticity |
| Sector logs as a whole | zode storage | availability, no unauthorized writes |
| Zephyr ledger | Zephyr service | no forged spends, no double spends |
| Node availability | every zode | resists floods and malformed input |

## Adversaries

1. **Network attacker**, including a future quantum adversary that records traffic now. Can read,
   drop, reorder, replay and inject bytes on any link.
2. **Malicious peer**: runs modified z2z or zode code, holds valid keys of its own, and can open
   many identities (identities are free).
3. **Malicious relay**: forwards circuits between peers.
4. **Malicious writer**: has a valid key and tries to write where it may not, or to write
   malformed or oversized data.
5. **Local unprivileged user or process** on the same machine as a zode.
6. **Thief of a vault file** (offline guessing).

Out of scope: a compromised zode host (root), side channels beyond the ones named below,
traffic analysis and metadata privacy, Sybil resistance beyond per-connection limits, and
availability against a network-level DDoS.

## Security claims and where they are enforced

### Transport (z2z)

- **C1 Confidentiality and integrity of links against a quantum network attacker.** ML-KEM-1024
  key agreement, session keys from HKDF-SHA-512 over the shared secret and the transcript hash,
  ChaCha20-Poly1305 with counter nonces, rekey after 2^20 records or 1 GiB
  (`crates/z2z/src/handshake/`, `record/`).
- **C2 Mutual authentication.** Both sides sign the transcript with ML-DSA-87; the dialer
  refuses a responder whose key fingerprint differs from the node id it dialed.
- **C3 Relay sees only ciphertext.** A relayed connection runs a full end-to-end handshake inside
  the circuit; the relay forwards opaque bytes under byte and time caps
  (`crates/z2z/src/relay/`).
- **C4 Channel messages are authentic and fresh.** Every channel message is an ML-DSA-87 signed
  envelope; receive checks run in a fixed order (size, channel, mode, duplicate, freshness,
  budgets, signature, policy hook) and nothing is delivered or forwarded before the signature
  verifies (`crates/z2z/src/channel/`).
- **C5 Bounded resources.** Every queue, cache, table, frame and message has a hard limit;
  misbehaving peers collect strikes and are disconnected and banned (`crates/z2z/src/limits.rs`).

### Data

- **C6 Only authorised writers write.** Every remote or gossiped append needs a valid writer
  signature over program, sector, mode and entry; per-program rules decide allowed modes and
  whether only the owner may write (`crates/zode/src/sector_handler/policy.rs`).
- **C7 Encrypted entries are well formed.** The shape proof shows that the ciphertext is the
  keyed-duplex encryption of a padded record matching the program's fixed layout, under a key
  the prover knows, bound to the program and sector ([`proofs spec`](../../spec/v0.3.0/proofs.md)).
  It does not show who the key belongs to; writer signatures cover authorship.
- **C8 Public entries match the program schema** and never carry proofs.
- **C9 Only channel members can decrypt** encrypted Interlink channels: the channel key is random
  and wrapped to each member with a signed ML-KEM-1024 envelope
  (`crates/grid-programs/interlink/src/channel_keys.rs`).
- **C10 The service KV store and RPC are local only.** KV requests from peers or RPC are refused;
  RPC listens on loopback, needs a bearer token stored owner-only, and refuses any request with an
  `Origin` header.
- **C11 Vault files resist offline guessing**: Argon2id at 128 MiB and 3 passes, header bound as
  associated data, root key rather than shares stored.

### Zephyr

- **C12 No spend without a valid proof enters a block.** Spend proofs (one input, two outputs,
  exact value conservation, nullifier derivation) are verified at ingest and again for every
  transaction of a proposal. Consensus messages are ML-DSA-87 signed, domain-separated.

## Known limitations and residual risk

- The RustCrypto `ml-kem` and `ml-dsa` crates and Plonky3 have not been independently audited.
- Identities are free; only per-connection and per-sender budgets limit a peer that opens many.
- Bans on an IP block every new connection from that IP and are checked after the handshake.
- Channel forwarding picks the first six subscribed peers; a full event queue drops channel
  messages silently.
- Freshness assumes clocks agree to within 5 minutes.
- Proving and verification take tens of milliseconds; verification runs off the event loop
  behind a semaphore, and excess work is refused rather than queued.
- In-process service appends may omit the writer signature (they never come from the network).
- `test-skip-proof-verification` exists for the load-test orchestrator only; release binaries are
  checked not to enable it (`scripts/check-release-features.sh`).
- Proof-specific review items are listed in [`README.md`](README.md#what-to-review-first).
