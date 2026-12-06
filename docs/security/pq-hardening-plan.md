# PQ-Only Security Hardening for the GRID

This is the working plan for moving the GRID to post-quantum-only cryptography and closing the
security gaps found in review. Phases run in order and each one lands separately. Decisions and
findings are recorded here as each phase lands, so later phases (and other contributors) can
refer back to them.

| Phase | Scope | Status |
| --- | --- | --- |
| 1 | Containment and guard rails | Done (see [Phase 1 record](#phase-1-record)) |
| 2 | Close exploitable bugs | Done (see [Phase 2 record](#phase-2-record)) |
| 3 | PQ identity and data crypto | Done (see [Phase 3 record](#phase-3-record)) |
| 4 | z2z replaces libp2p | Done (see [Phase 4 record](#phase-4-record)); the encrypted-channel UI moved to Phase 6 |
| 5 | Hash-based proofs replace Groth16 | Not started. The p5-stark-spike is done and landed (q4): see `docs/security/p5-stark-spike.md` and [Phase 5 decisions](#phase-5-decisions-settled-before-the-phase) |
| 6 | Simplify, document, verify | Not started |

## Review findings

### Critical

- An SSH private key for the default relay host was committed:
  `deploy/aws/relay/.keys/grid-relayd-1772257210.pem`, with host details in
  `deploy/aws/relay/.state`. That host is the hardcoded `DEFAULT_RELAY_PEER` in
  `crates/grid-net/src/config.rs`.
- The Groth16 setup is seeded from a public constant (`SETUP_SEED` in
  `crates/grid-proof-groth16/src/setup.rs`), so anyone can forge proofs.
- The shape circuit enforces nothing. `crates/grid-proof-groth16/src/circuit.rs` computes the
  Poseidon encryption outside the constraint system and only constrains a free witness to equal
  the public hash. Schema conformance is never checked.
- The sector protocol is unauthenticated. `KvPut`, `KvDelete` and `KvPrefixScan` skip all checks
  and can be reached from any peer (`crates/zode/src/sector_handler.rs`).
- The Interlink channel key is derived from a constant (`derive_test_sector_key` in
  `crates/zode-bin/src/interlink.rs`). Signatures are checked on the Ed25519 half only.

### High and medium

- Cryptography is classical-only: libp2p transport and identities, Zephyr consensus signatures,
  Ed25519-only DIDs and the hybrid zid.
- `crates/grid-crypto/src/poseidon.rs` uses placeholder Poseidon parameters. Zephyr spend proofs
  are skipped by default and use a toy hash.
- RPC allows any origin and the key is optional (`crates/grid-rpc/src/server.rs`). The service
  token key is derived from the time and the PID (`crates/grid-service/src/registry.rs`).
- The vault keeps all Shamir shares in one file and holds the password in memory
  (`crates/zode-bin/src/vault.rs`). The zid testkit is enabled in the shipped app.
- ml-dsa 0.0.4 is a pre-release that predates the fix for a signing side-channel
  (RUSTSEC-2025-0144). **Confirmed by the Phase 1 advisory scan** (see
  [ml-dsa and RUSTSEC-2025-0144](#ml-dsa-and-rustsec-2025-0144)).

## Target cryptography

- Signatures: ML-DSA-87 only. Key agreement: ML-KEM-1024 only. No classical fallback.
- Symmetric primitives: XChaCha20-Poly1305, HKDF-SHA-512 and Argon2id.
- Proofs: Plonky3 `p3-uni-stark` with `HidingFriPcs`. It is hash-based, needs no trusted setup
  and runs in ZK mode.
- In-proof cipher: a Poseidon2 duplex sponge over the STARK field, using the library's
  published constants.
- Every signature, envelope and handshake carries an algorithm identifier.
- Libraries: the RustCrypto `ml-kem` and `ml-dsa` crates (pure Rust), pinned to exact current
  versions. They have not been independently audited; that is recorded residual risk.

## Phases

Phases run in order: P1, P2, P3, P4, P5, P6. A Phase 5 spike may start after P1; it runs as a
separate piece of work and touches no existing code. Every phase ends with `cargo build` and
`cargo test` passing across the workspace.

### Phase 1: Containment and guard rails

Goal: nothing sensitive is tracked, and CI starts watching dependencies.

- **p1-containment:** remove `deploy/aws/relay/.keys/grid-relayd-1772257210.pem`,
  `deploy/aws/relay/.state`, `deploy/aws/relay/artifacts/grid-relayd.exe` and `zode-debug.log`
  from the tree, and extend `.gitignore` (`.zode-*/`, `.keys/`, `.state`, `*.log`). Git history
  is not rewritten and nothing is force-pushed; the user decides that separately.
- **p1-guardrails:** add `deny.toml` and a CI job. The advisory scan is enforced from the start.
  A ban list for elliptic-curve crates (ed25519-dalek, x25519-dalek, curve25519-dalek, k256,
  p256, ring and others) and libp2p crates starts as warnings and becomes an error in Phase 6.
- Run the advisory scan once and record its findings here.
- **User actions:** revoke the EC2 key pair, rebuild the relay host and give it a new relay
  identity. Purge history only with the user's explicit go-ahead.

### Phase 2: Close exploitable bugs

No new cryptography and no wire change.

- **p2-node-hardening:**
  - Serve KV operations only to in-process services; reject them from the network and from RPC.
  - In RPC, remove the CORS layer, always require a token (generate one if unset) and listen on
    loopback only.
  - Derive the service token key from the OS RNG.
  - Add per-program storage quotas (`max_per_program_bytes` is unlimited today).
- **p2-relay-hardening:** give the relay identity file owner-only permissions, and cap circuit
  bytes and duration.

Done when tests show that a remote peer cannot run any KV operation, that unauthenticated or
cross-origin RPC is refused, and that a program at its quota rejects further appends.

### Phase 3: PQ identity and data crypto

libp2p still carries the traffic in this phase.

- **p3-zid** (sibling repo `../zid`):
  - Delete Ed25519 and X25519 from `../zid/src/keys`, `../zid/src/ops` and `../zid/src/did.rs`,
    and remove `verify_did_ed25519` and `ed25519_signing_key`.
  - `HybridSignature` becomes a single tagged `Signature`, and encapsulation uses ML-KEM only.
  - A DID becomes a 32-byte fingerprint of the ML-DSA public key; the full key is published in
    the ZID record.
  - Zeroize seeds and keys, move the HKDF labels to v2, and make the testkit a dev-dependency
    only.
  - Move to an ml-dsa release containing the RUSTSEC-2025-0144 fix (>= 0.1.0-rc.3), pinned
    exactly.
- **p3-envelopes:**
  - `crates/grid-crypto/src/wrap.rs` wraps keys with ML-KEM only and adds an ML-DSA signature
    over each envelope entry, replacing the implicit sender authentication of X25519.
  - Use constant-time comparisons and strict canonical decoding in `grid-core` and
    `grid-crypto`.
  - Update `crates/grid-sdk/src/sector.rs` and the program crates, and remove the Ed25519-only
    fallback from the spec.
- **p3-write-auth:** every append, direct or gossiped, carries an ML-DSA writer signature. Add a
  per-program write policy in `crates/zode/src/sector_handler.rs`: owner-only for ZID, and
  authenticated plus quota for Interlink.
- **p3-vault:**
  - The vault stores the root key directly, under stronger Argon2id parameters.
  - Add a versioned header, bound as associated data.
  - Handle the password as zeroized memory.
  - Keep Shamir only for export and recovery.
- **p3-interlink:** encrypted channels get a random per-channel key, wrapped to the members via
  `KeyEnvelope`. Every channel gets full signature verification.
- **p3-channel-modes:**
  - Add two explicit modes: Encrypted (ciphertext under the channel key) and Public (plaintext,
    no key).
  - Encryption stays in the data layer (`grid-crypto`, `grid-sdk/src/sector.rs`).
  - Programs declare which modes they allow: Interlink allows both, chosen per channel; Zephyr
    consensus is public.
  - The mode is bound into the sector id derivation and into the signed append. The SDK refuses
    to send plaintext to an encrypted channel.
  - Both modes need the writer signature. Public entries carry no shape proof; the zode checks
    them directly against the program's field schema.

Done when:
- zid links no elliptic-curve crate.
- An unsigned or wrongly signed append is rejected on both paths, in both modes.
- A non-member cannot decrypt an encrypted Interlink channel.
- Anyone can read a public one.

### Phase 4: z2z replaces libp2p

Naming: the user renamed "libz2z" to "z2z" (crate `crates/z2z`); every reference in this plan uses the new name.

Relay decision (user, during Phase 4): there is no AWS/EC2 relay host to rotate or redeploy, so the
leaked relay key needs no rotation and the redeploy is not a blocker. Phase 4 does the code side
only: `grid-relayd` runs over the z2z relay server, the deploy scripts and `docs/run-a-relay.md`
stay current so a relay can be stood up later, the code ships no default relay address that points
at a host that will not answer, and the Phase 4 done checks prove the relay path with a relay
started inside the test.

The new crate is `crates/z2z`. Its rules:
- A module exists only if `crates/grid-net` or `crates/grid-relayd` calls it.
- It depends on no `grid-*` crate and not on zid. Signing goes through a small `Signer` trait;
  verification uses ml-dsa directly.
- Payloads are opaque bytes; typed CBOR stays in `grid-net`.
- There is no anonymous traffic: every byte is tied to a verified ML-DSA key.
- `#![forbid(unsafe_code)]`, no proc macros, and a hard bound on every queue, cache, message and
  peer table.

Modules:
- **identity and addr:** a node id is the 32-byte fingerprint of an ML-DSA-87 key. Addresses
  take the form `z2z://node_id@host:port`, plus a relayed form.
- **tcp, handshake and record:** one TCP transport, with ChaCha20-Poly1305 records, counter
  nonces and rekeying.
- **conn:** messages are split across fixed-size records, each tagged with a static protocol
  number. Includes keepalive.
- **node:** one struct with `next_event()` and connection limits.
- **reqres:** request ids, timeouts, inbound concurrency limits and per-peer rate limits. The
  sender is always the handshake-authenticated peer.
- **channel:** encrypted and public channels, each with a mandatory sender proof.
- **peers:** signed peer records, peer exchange, a bounded peer store and dial backoff. Observed
  and listen addresses are exchanged in the handshake.
- **relay:** the client can reserve, listen and dial via a relay. The server sits behind a cargo
  feature and forwards end-to-end encrypted records under byte and time limits.

Not built: QUIC, WebSocket, WebRTC, DHT, mDNS, AutoNAT, hole punching, UPnP, GossipSub mesh and
scoring, protocol negotiation, and generic behaviour composition.

Channels:
- A channel has a name and a mode, and its id is a hash of both. z2z never encrypts channel
  content.
- Every message is a signed envelope: suite id, channel id, mode, sender node id, timestamp,
  body, and an ML-DSA-87 signature over all of it.
- The envelope carries the sender's 32-byte id. The delivering peer supplies the full key once
  per connection, and it is kept in a bounded cache. There is no unsigned publish or forward.
- Checks on receive, in order. Any failure drops the message and counts against the peer.
  1. Size, channel, mode, duplicate and freshness.
  2. Per-connection budget.
  3. Sender signature.
  4. Per-sender budget.
  5. Caller policy hook.
  6. Deliver, and forward with a bounded fan-out to subscribers.
- Replay protection is a freshness window plus a duplicate cache that outlives the window.
- Strikes past a threshold disconnect the peer and temporarily ban its node id and address.

API shape: `Node::start(config, signer).await?`, `node.dial(addr)?`,
`Channel::encrypted(name)` / `Channel::public(name)`, `subscribe`, `publish`,
`request(peer, PROTO_SECTOR, bytes)`, `respond(channel, bytes)` and `next_event().await`. It is
sized to the 13 `NetworkService` methods used today.

- **p4-z2z-spec:** write `docs/spec/v0.3.0/z2z.md` before any code. The handshake:
  1. I to R: Hello (suite id, nonce, ephemeral ML-KEM-1024 key).
  2. R to I: KEM ciphertext and nonce.
  3. R to I: the encrypted node ML-DSA-87 key and a transcript signature.
  4. I to R: the same.
  5. Session keys come from HKDF over the shared secret and the transcript hash.
  6. ChaCha20-Poly1305 frames with counter nonces follow.
- **p4-z2z-core:** scaffold with identity, addr, tcp, handshake and record.
  - The dialer checks the responder's fingerprint against the address.
  - Inbound handshakes get a per-address rate limit, a short deadline and a cap on pending
    handshakes.
  - Known-answer and tamper tests.
- **p4-z2z-node:** conn, node and reqres, with in-process multi-node tests.
- **p4-z2z-channels:** tests that unsigned, forged, stale or replayed messages are neither
  delivered nor forwarded, and that a flooding peer is cut off.
- **p4-z2z-peers-relay:** the dial filtering and backoff rules from
  `crates/grid-net/src/service.rs` and `crates/grid-net/src/addr.rs` move here.
- **p4-grid-net-adapter:**
  - grid-net keeps `NetworkService` and `NetworkEvent` as a thin layer that encodes
    `SectorRequest`, `SectorResponse` and `DirectMessage`. The `Zx` display prefix stays.
  - Program topics become channels, following each program's declared modes.
    `NetworkEvent::GossipMessage` carries a mandatory verified sender instead of
    `Option<ZodeId>`.
  - The sector handler's write policy and proof checks run in the channel policy hook
    (`crates/zode/src/gossip.rs`).
  - Remove libp2p from the workspace and replace `Multiaddr` and `Keypair` in zode, zode-bin,
    zode-cli, grid-sdk and the orchestrator. Port `crates/grid-net/tests/connectivity.rs`.
- **p4-node-identity:** a machine ML-DSA key replaces the libp2p keypair in the vault and in
  `NodeIdentity`. Zephyr proposals, votes and certificates are signed with it, domain-separated.
  This must land together with the transport.
- **p4-relayd:** `crates/grid-relayd/src/main.rs` becomes a thin binary over the z2z relay
  server. Peers handshake through the relay, so it sees only ciphertext. Update the deploy
  scripts.

Done when:
- libp2p, ed25519-dalek, x25519-dalek, snow, rustls and ring are gone from `Cargo.lock`.
- z2z builds and passes its tests with no `grid-*` or zid dependency.
- Two nodes sync a sector directly and via the relay, on both encrypted and public channels.
- Handshake tamper tests fail closed.
- Channel messages with an invalid signature are never delivered or forwarded.

### Phase 5: Hash-based proofs replace Groth16

- **p5-stark-spike** (separate piece of work, after P1): confirm the ZK configuration, choose the
  field and FRI parameters for at least 128-bit security, and measure proof size and proving time
  for the 1 KB and 4 KB buckets.
- **p5-shape-a:**
  - A new `grid-proof-stark` crate replaces `crates/grid-proof-groth16`. There is no setup, so the
    key files and `ensure_keys` in `crates/zode/src/zode.rs` go away.
  - Shape proofs are for encrypted channels only. The constraints enforce that:
    - the ciphertext is the Poseidon2 encryption of the plaintext;
    - its hash matches the public value;
    - the program and sector ids are bound as public inputs;
    - the padding is well formed.
  - The same change deletes the BN254 Poseidon module and the arkworks dependencies.
  - Raise the proof and message size limits in `crates/grid-core/src/sector_protocol.rs` and in
    z2z to match the measured sizes.
- **p5-shape-b:** schema conformance of the plaintext fields. This milestone carries the most
  design uncertainty.
- **p5-zephyr-spend:** the spend proof moves to the same backend, with real Poseidon2
  commitments, nullifiers and range checks. Verification is on by default; the skip switch is
  for tests only.

Done when:
- No `ark-*` crate remains in `Cargo.lock`.
- Proofs for the wrong key, the wrong sector or malformed padding are rejected.
- A Zephyr transaction without a valid proof never enters a block.

### Phase 6: Simplify, document, verify

- **p6-cleanup:** delete the WASM host stubs in `crates/grid-service/src`, the placeholder
  `grid-programs-zfs` crate, and the dependencies `cargo machete` reports as unused. Review the
  non-migration advisory ignores in `deny.toml`.
- **p6-docs:** update `README.md`, `docs/grid-protocol.md`, the specs and the whitepaper to match
  the code.
- **p6-gates:**
  - The ban list becomes a hard CI failure (drop `-W banned`), and `cargo tree` confirms that no
    elliptic-curve crate is linked.
  - Fuzz the z2z handshake, record, message and channel envelope decoders, and the grid-net
    CBOR decoders.
  - Add negative proof tests and authorization tests for every request type.
  - Add a multi-node flood test: honest traffic gets through while one peer floods valid and
    invalid messages.
- **p6-review:** assemble the specs, the threat model and the test evidence for an independent
  review of z2z and the proof statements.

Done when CI fails on any banned crate, `cargo machete` is clean and the review package is
assembled.

## Choices made

- ML-KEM-1024 and ML-DSA-87.
- Fingerprint DIDs instead of `did:key`.
- The relay is kept, as a minimal forwarder.
- Bootstrap plus peer exchange instead of a DHT.
- Flood gossip instead of GossipSub.
- z2z lives in this workspace at `crates/z2z`, with no GRID dependencies.
- grid-net is kept as a thin typed adapter.
- The channel sender proof is separate from the GRID writer signature. That makes two ML-DSA-87
  signatures per append, about 9 KB.
- The channel mode is chosen per Interlink channel or per program, and is immutable.
- Shape proofs arrive in two milestones.
- Clean break at v0.3.0: no migration, and zid loses zero-id compatibility.

## Risks

- z2z is new, unreviewed protocol code and needs an outside review.
- The library may grow; the rule that a module exists only if it is called limits this.
- Identities are free. Only per-connection limits apply; write grants or proof of work are the
  next step.
- Each message carries a 4.6 KB signature, and each hop costs one ML-DSA verification.
- The freshness window assumes clocks agree to within minutes.
- STARK proofs are tens to hundreds of KB, against 128 bytes for Groth16.
- Without QUIC or a DHT, the network leans more on bootstrap nodes and relays.
- Groth16 proofs stay forgeable between P2 and P5. Write authentication from P3 protects stored
  data in that window.

## Phase 1 record

### What landed

- The relay SSH key, the relay deploy state, the prebuilt `grid-relayd.exe` and `zode-debug.log`
  are no longer tracked. `git ls-files` lists no keys, state files, binaries or logs.
- `.gitignore` ignores `.zode-*/`, `*.pem`, `*.key`, `*.log`, `.env`, `.keys/`, `.state` and
  `deploy/**/artifacts/`.
- `deploy/aws/relay/02-create-security-group.sh` requires `SSH_INGRESS_CIDR` when it creates the
  security group, and refuses to open SSH to `0.0.0.0/0` or `::/0`. Documented in
  `deploy/aws/relay/00-env.example` and `deploy/aws/relay/README.md`.
- `deny.toml` holds the advisory policy, the source policy and the ban list (elliptic-curve, RSA,
  TLS, Noise, QUIC, arkworks pairing crates and libp2p).
- `.github/workflows/supply-chain.yml` runs on every push to master, on every pull request and
  daily:
  - `cargo deny check advisories` (enforced).
  - `cargo deny check sources` (enforced).
  - `cargo deny check bans -W banned` (reported only).
- `Cargo.lock` was refreshed with semver-compatible updates that clear 31 advisories (see below).
  No `Cargo.toml` changed.

### User actions (not done by agents)

- **Rotate the relay credentials.** The committed key is still in git history and must be treated
  as compromised. Revoke the EC2 key pair `grid-relayd-1772257210`, rebuild the relay host, and
  give it a new relay identity (which changes `DEFAULT_RELAY_PEER` in
  `crates/grid-net/src/config.rs`).
- **History purge.** Rewriting history to drop the key, binary and log, and force-pushing the
  result, happens only with the user's explicit go-ahead. Rotation is what makes the key
  harmless; a purge only reduces exposure.

### Decisions

- **Enforce advisories now, with a reasoned ignore list.** Enforcing the scan as found would fail
  CI from the first run. Every advisory with a semver-compatible fix was fixed in `Cargo.lock`.
  The rest are listed in `[advisories] ignore`, each with its reason and the phase that removes
  the crate. Any new advisory fails CI. Delete an ignore entry as soon as its crate leaves the
  lockfile; cargo-deny warns about unused entries.
- **Ban list as warnings until Phase 6.** It runs as `cargo deny check bans -W banned`. Phase 6
  drops the flag. The list also names arkworks pairing crates, RSA, TLS stacks, Noise and QUIC,
  which the migration removes too.
- **zid in CI.** zid is a git dependency pinned to a commit in the workspace `Cargo.toml`, so CI
  checks out this repository alone and runs cargo-deny with `--locked`. The `sources` policy
  allows that one git repository and denies any other git or registry source.
- **No history rewrite and no key rotation** (see the user actions above).
- **One commit from the user's checkout reused.** The commit removing the four files was first
  made locally in the user's checkout, together with the security-group change. It was
  cherry-picked as-is, so the user's local copy is dropped as already applied when they rebase.

### First advisory scan

The scan ran on 2026-12-05 with cargo-deny 0.20.2 and the RustSec database of that day, against
`Cargo.lock` as on master (zid at `346a9f4`, the commit master now pins).

It reported 45 advisories (34 vulnerabilities, 3 unsound, 8 unmaintained) and 3 yanked crates.
After the lockfile update, `cargo deny check advisories` passes, with the remaining 14 advisories
and 1 yanked crate ignored explicitly. pin-project-lite 0.2.17, reported yanked after the
re-resolve, was updated as well.

Fixed by semver-compatible lockfile updates:

| Crate | From | To | Advisories |
| --- | --- | --- | --- |
| anyhow | 1.0.102 | 1.0.105 | RUSTSEC-2026-0190 (unsound) |
| crossbeam-epoch | 0.9.18 | 0.9.21 | RUSTSEC-2026-0204 |
| libp2p-gossipsub | 0.49.2 | 0.49.5 | RUSTSEC-2026-0535, -0536, -0537 |
| libp2p-quic | 0.13.0 | 0.13.1 | RUSTSEC-2026-0525 |
| libz-sys | 1.1.24 | 1.1.33 | RUSTSEC-2026-0418 |
| quinn-proto | 0.11.13 | 0.11.19 | RUSTSEC-2026-0037, -0185, -0338, -0339, -0340, -0342, -0523, -0524 |
| quinn-udp | 0.5.14 | 0.5.16 | RUSTSEC-2026-0538 |
| rand | 0.8.5 | 0.8.8 | RUSTSEC-2026-0097 (unsound) |
| rustls | 0.23.37 | 0.23.48 | RUSTSEC-2026-0285, -0346, -0348, -0349 |
| rustls-webpki | 0.103.9 | 0.103.17 | RUSTSEC-2026-0049, -0098, -0099, -0104, -0382 |
| snow | 0.9.6 | 0.9.7 | RUSTSEC-2026-0626 |
| tokio | 1.49.0 | 1.54.1 | RUSTSEC-2026-0386 (unsound) |
| url | 2.5.8 | 2.5.9 | RUSTSEC-2026-0592 |
| webbrowser | 1.1.0 | 1.2.8 | RUSTSEC-2026-0257 |
| zstd-sys | 2.0.16 | 2.2.0 | RUSTSEC-2026-0410 |
| async-executor | 1.14.0 | 1.14.1 | yanked |
| clipboard-win | 5.4.1 | 5.5.0 | yanked |
| pin-project-lite | 0.2.17 | 0.2.19 | yanked |

Ignored, with the change that removes each one:

| Advisory | Crate | Kind | Reaches us via | Removed by |
| --- | --- | --- | --- | --- |
| RUSTSEC-2025-0144 | ml-dsa 0.0.4 | vulnerability | zid | Phase 3, p3-zid |
| RUSTSEC-2026-0620 | curve25519-dalek 4.1.3 | vulnerability (AVX-512 backend) | ed25519-dalek (zid, Zephyr), libp2p-identity | Phases 3-4 |
| RUSTSEC-2026-0534 | libp2p-gossipsub 0.49.5 | vulnerability (fix only in 0.50) | libp2p | Phase 4 |
| RUSTSEC-2026-0105 | core2 0.4.0 | unmaintained and yanked | multihash, libp2p-core | Phase 4 |
| RUSTSEC-2024-0388 | derivative 2.2.0 | unmaintained (proc macro) | arkworks | Phase 5 |
| RUSTSEC-2024-0436 | paste 1.0.15 | unmaintained (proc macro) | arkworks | Phase 5 |
| RUSTSEC-2025-0055 | tracing-subscriber 0.2.25 | vulnerability | ark-relations | Phase 5 |
| RUSTSEC-2026-0441 | pin-utils 0.1.0 | unmaintained | hyper, axum | Reviewed in p6-cleanup |
| RUSTSEC-2026-0194, -0195 | quick-xml 0.38.4 | vulnerability | wayland-scanner (build-time proc macro, bundled XML) | Reviewed in p6-cleanup |
| RUSTSEC-2026-0192 | ttf-parser 0.25.1 | unmaintained | egui, winit (desktop app) | Reviewed in p6-cleanup |
| RUSTSEC-2026-0370, -0371, -0372 | zvariant, zbus_names, zvariant_derive | unmaintained | accesskit, atspi (desktop app) | Reviewed in p6-cleanup |

The ban check currently reports 42 banned crates still linked. The arkworks crates come in
through Groth16 and the BN254 Poseidon module. curve25519-dalek, ed25519 and ed25519-dalek come
in through zid, Zephyr and libp2p-identity. x25519-dalek comes in through zid and libp2p-noise. The libp2p stack,
multiaddr, multihash and yamux come in through grid-net. QUIC and TLS (quinn, rustls,
rustls-webpki, rcgen, x509-parser and ring) and snow come in through libp2p.

### ml-dsa and RUSTSEC-2025-0144

**ml-dsa 0.0.4 is affected.** RUSTSEC-2025-0144 is a timing side-channel in the Decompose step
that ML-DSA signing uses to generate the signature hints. The integer division is not constant
time. The fix replaces it with a constant-time Barrett reduction and ships in ml-dsa
0.1.0-rc.3 (RustCrypto/signatures#1144).

- **Exposure:** ml-dsa reaches the GRID only through zid. Only signing is affected, which means
  zid identity and machine keys signing on shared hardware are exposed to a local or co-resident
  attacker who can time many signatures. Verification is not affected.
- **Why it is not fixed now:** `cargo update` cannot fix it, because 0.0.x to 0.1.0-rc.x is a
  breaking pre-1.0 bump with API changes in zid.
- **Plan:** fix it in p3-zid, which pins ml-dsa (and ml-kem) to exact versions at or above the
  fixed release. Until then it is accepted residual risk, ignored explicitly in `deny.toml`
  under RUSTSEC-2025-0144.
- **ml-kem 0.2.3** has no advisory at the time of the scan.

## Phase 2 record

### What landed

- **KV is in-process only.** `SectorRequestHandler::handle_sector_request` takes a
  `RequestOrigin` (`Local` or `Remote`). Network peers (`handle_incoming_sector`) and RPC (through
  the new `RpcSectorDispatch` adapter) are `Remote`; services get the handler itself as their
  `SectorDispatch`, which is `Local`. Every KV variant from a `Remote` origin is answered with
  `ErrorCode::PolicyReject` before storage is touched, and counts a policy rejection. The `kv.*`
  JSON-RPC methods are gone (method not found). The wire format is unchanged.
- **RPC** (`crates/grid-rpc`):
  - The CORS layer is removed, and tower-http no longer has the `cors` feature. Any request with
    an `Origin` header gets 403, on every route.
  - A Bearer token is required on every route, including the merged service routes (Interlink,
    Zephyr, identity), by a middleware over the whole router. Missing, wrong or non-Bearer
    credentials get 401. The comparison is constant time.
  - With no key (or an empty one) configured, a token is generated from 32 bytes of OS randomness
    (64 hex characters). A configured key shorter than 16 characters is refused (`WeakApiKey`).
  - The zode writes the effective token to `<data_dir>/rpc.token`, owner-only (0600) on Unix,
    through a fresh temporary file and a rename. Only the path is logged.
  - `start` refuses a non-loopback bind address (`NonLoopbackBind`); `validate_bind_addr` lets
    `zode-cli` and `zode-bin` check `--rpc-bind` and the settings up front.
  - `RpcServer::auth_required` is removed; the status reports `rpc_auth_required = true` whenever
    RPC runs.
- **Service token key** (`crates/grid-service/src/registry.rs`): 32 bytes from `OsRng` instead of
  a hash of the time and the PID.
- **Per-program storage quotas:**
  - `SectorStore::program_size_bytes` (required, no default) sums the log entry bytes stored for a
    program; RocksDB walks the program prefix of the sectors column family.
  - `ProgramQuota` in `crates/zode/src/sector_handler/quota.rs` keeps a usage counter per program,
    loaded lazily from storage (no lock held during I/O). Every write path reserves before it
    writes and releases on failure or duplicate: direct append, batch append, gossip `insert_at`
    and the gossip conflict fallback.
  - Over quota: `ErrorCode::StorageFull` on direct and batch appends,
    `GossipRejectReason::QuotaExceeded { used, max }` on gossip. A gossip retry of an entry already
    stored still reports `Duplicate`.
  - `SectorLimitsConfig::max_per_program_bytes` defaults to `Some(1 GiB)`
    (`DEFAULT_MAX_PER_PROGRAM_BYTES`); `zode-cli --max-program-bytes` overrides it, and `0` turns it
    off.
- **Relay** (`crates/grid-relayd`):
  - The identity key file is created 0600 in the same call that creates it, and directories the
    relay creates for it get 0700. An existing key file readable by group or others is tightened to
    0600 with a warning; if that fails, the relay refuses to start.
  - Circuits are capped at 1 hour and 1 GiB by default (they were 24 hours and unlimited).
    `--max-circuit-secs` / `GRID_RELAY_MAX_CIRCUIT_SECS` (1 to 86400) and `--max-circuit-bytes` /
    `GRID_RELAY_MAX_CIRCUIT_BYTES` (1 byte to 16 GiB) change them. The deploy scripts pass them
    through and create the key directory 0700.
  - `main.rs` is split into `config.rs`, `identity.rs` and `addr.rs`.

### Tests for the done criteria

- Remote peers cannot run any KV operation: `crates/zode/src/sector_handler/tests.rs`
  (`remote_kv_requests_are_refused_and_change_nothing`, `rpc_dispatch_is_remote_and_refuses_kv`,
  with `local_kv_requests_are_served` as the control).
- Unauthenticated or cross-origin RPC is refused: `crates/grid-rpc/src/server/tests.rs` drives the
  router without sockets (no token, wrong token and wrong scheme get 401; `Origin` and preflight
  get 403; service routes need the token; `kv.put` is method not found; non-loopback bind and weak
  keys are refused).
- A program at its quota rejects further appends: single, batch and gossip appends, with the other
  program unaffected, reservations released after a failed write, duplicates not counted, and usage
  reloaded from existing data after a restart.
- Relay: file and directory modes on create, tightening on load, and the cap parsing bounds.

### Decisions

- **KV refusal by origin, not by removing the wire variants.** Phase 2 promises no wire change, so
  `SectorRequest::Kv*` stays and is refused for `Remote` callers.
- **The token is required on service routes too.** Nothing in this repository calls those routes
  over HTTP; an outside client has to send the token from `rpc.token`.
- **Default quota of 1 GiB per program**, counting log entry payload bytes only. Proofs are bounded
  by the proof size limit and the service KV is reachable only by local services, so neither is
  counted. The quota is per node; it does not stop a peer spreading data over many programs a node
  subscribes to, which write authentication in Phase 3 addresses.
- **Relay caps of 1 hour and 1 GiB per circuit**, configurable. A relay that cannot tighten its key
  file refuses to start rather than run with a readable key.
- **Clippy is not yet a clean gate.** `cargo clippy --workspace --all-targets -- -D warnings`
  already failed on master (grid-net, Zephyr, grid-storage `kv_prefix_scan`, zode-bin helpers);
  the code this phase adds is clippy-clean. Clearing the existing lints is left to p6-cleanup.

## Phase 3 decisions (settled before the phase)

- **zid is vendored, not edited upstream.** The plan had p3-zid edit the sibling repo `../zid`.
  Since the zid build fix, zid is a git dependency pinned to `346a9f4`, and zero-auth also depends
  on the upstream crate, so a PQ-only break there would break other users. Phase 3 brings zid into
  this workspace as `crates/zid`, a PQ-only fork, and points `[workspace.dependencies] zid` at it.
  Upstream zid is left untouched.

## Phase 3 record

### What landed

- **p3-zid:** `crates/zid` is a post-quantum-only fork (v0.3.0) of zid, and
  `[workspace.dependencies] zid` points at it; upstream zid is untouched.
  - ML-DSA-87 signatures (`ml-dsa =0.1.2`, which contains the RUSTSEC-2025-0144 fix) and
    ML-KEM-1024 encapsulation (`ml-kem =0.3.4`), both pinned exactly. Hedged signing with OS
    randomness.
  - Every encoding is tagged and decoded strictly: `Signature` (algorithm byte + 4,627 bytes),
    `IdentityVerifyingKey` (algorithm byte + 2,592 bytes), `MachinePublicKey` (version 1 ||
    ML-DSA-87 key || ML-KEM-1024 key || capabilities u32 LE || epoch u64 LE, 4,173 bytes) and
    `EncapBundle` (algorithm byte + 1,568 bytes).
  - A DID is `did:zid:` + base58 of the 32-byte fingerprint SHA3-256("zid:fingerprint:v2" ||
    algorithm || ML-DSA-87 key). Fingerprints compare in constant time.
  - HKDF-SHA-512 with `zid:v2:*` labels; seeds, keys and shared secrets are zeroized.
  - The testkit is a dev-dependency only; zode-bin no longer enables it.
  - `cargo tree -p zid -e normal` links no ed25519, x25519 or curve25519 crate. The
    RUSTSEC-2025-0144 ignore and the zid `allow-git` entry are gone from `deny.toml`.
- **p3-envelopes:** `KeyEnvelopeEntry` (suite 1) wraps a sector key with ML-KEM-1024,
  HKDF-SHA-512 (bound to program, sector, both fingerprints and the KEM ciphertext) and
  XChaCha20-Poly1305, and carries the sender's ML-DSA-87 signature over every field. Unwrap
  checks suite, fingerprints and signature before decapsulating. Constant-time comparisons for
  ids, hashes, tags and fingerprints; `decode_canonical` rejects trailing bytes and any
  non-canonical encoding (`decode_cbor_lenient` is used only for Zephyr global gossip, whose
  `#[serde(default)]` fields peers may omit).
- **p3-write-auth and p3-channel-modes:** every append names a `ChannelMode` (encrypted or
  public) and carries an ML-DSA-87 writer signature over the program, mode, sector and entry
  (`docs/spec/v0.1.0/16-sector-append-protocol.md`). The zode (`crates/zode/src/sector_handler/`)
  enforces, on direct, batch and gossip appends: allowed modes per program, the writer signature,
  the write policy (`OwnerOnly` for ZID: own sector `SHA-256("did/" || DID)` and, for public
  records, `owner_did` = writer with a matching `owner_key`; `Authenticated` for Interlink),
  shape proofs for encrypted entries, and schema checks with no proof for public entries. Writers
  are stored, counted against the quota and returned by ReadLog. Interlink sector ids bind the
  mode. The SDK only appends `SectorCiphertext` to encrypted channels
  (`sector_append_encrypted`), signs every append, and verifies writers against the message's
  `sender_did`.
- **p3-interlink:** `grid_programs_interlink::channel_keys` gives an encrypted channel a random
  key, wrapped to each member with a signed `KeyEnvelopeEntry` inside a `ChannelKeyRecord`
  published as a public entry by the creator. The constant-derived Interlink test key is deleted;
  the shared test channel is now a public channel with signed messages.
- **p3-vault:** `crates/zode-bin/src/vault/`. Format v2 is a 58-byte header (`ZVLT`, version 2,
  KDF id 1 = Argon2id v0x13, m/t/p costs, 16-byte salt, 24-byte nonce) followed by the
  XChaCha20-Poly1305 ciphertext; the header is the associated data. Defaults are 128 MiB, 3 passes,
  1 lane; files outside 64 MiB-4 GiB, 2-20 passes or 1-16 lanes are refused before Argon2 runs. The
  vault stores the 32-byte root key, not Shamir shares; shares are made only on export and used
  only for recovery. Passwords live in `Zeroizing<String>` and are cleared after use; the session
  keeps the derived key, not the password. Files are written 0600 through a temp file and rename.
  Old vaults are refused with a message to recover from shares.

### Tests for the done criteria

- zid links no elliptic-curve crate (`cargo tree`), and `crates/zid/tests/it` covers strict
  decoding, signatures, encapsulation, DIDs and derivation.
- Unsigned or wrongly signed appends are rejected on the direct, batch and gossip paths, in both
  modes (`crates/zode/src/sector_handler/tests/write_auth.rs`, `modes.rs`, `owner.rs`).
- A non-member cannot decrypt an encrypted channel
  (`crates/grid-programs/interlink/src/channel_keys_tests.rs`), and anyone can read and verify a
  public one (`crates/grid-sdk/src/sector.rs` tests).

### Decisions

- **Messages lose their inner signatures.** An ML-DSA-87 signature (4,627 bytes) does not fit the
  4 KB Groth16 bucket, so `ZMessage` and `ZidMessage` drop `signature`; the append's writer
  signature authenticates them, and `ZidMessage` publishes the full `owner_key`.
- **Local service appends may omit the writer** until Phase 4 gives the node its own ML-DSA key.
  They never come from the network or RPC.
- **The shared Interlink test channel became public**, because its old key was derived from a
  public constant. Creating, joining and adding members to encrypted channels in the zode-bin UI
  is not built yet; the library (`channel_keys`) and its tests are. It is picked up with the
  grid-net adapter in Phase 4, when channels move to z2z.
- **Spec docs carry a Phase 3 note**; the full rewrite of the v0.1.0 specs is p6-docs.
- **Clean break:** stored entries and vaults from before Phase 3 are not migrated.

## Phase 4 record

### What landed

- **Spec:** `docs/spec/v0.3.0/z2z.md`, written before the code and kept in step with it.
- **z2z** (`crates/z2z`, no `grid-*` or zid dependency, `#![forbid(unsafe_code)]`, every queue,
  cache and table bounded):
  - identities (node id = zid fingerprint of the ML-DSA-87 key), strict `z2z://` addresses;
  - the ML-KEM-1024 + ML-DSA-87 handshake, with a known-answer test and tamper tests on every
    message, and the dialer checking the responder's node id;
  - ChaCha20-Poly1305 records with counter nonces, fragmentation up to 4 MiB and rekeying;
  - a TCP listener with a pending-handshake cap, a per-IP rate limit and a handshake deadline;
  - connections, the node, request/response (timeouts, per-peer concurrency caps and rate
    limits) and signed channels with the receive checks in the specified order, a duplicate
    cache that outlives the freshness window, strikes and bans;
  - signed peer records, peer exchange, a bounded peer store with backoff and the address
    filtering ported from grid-net;
  - the relay client, and a relay server behind the `relay-server` feature that forwards
    end-to-end encrypted records under byte and time caps.
- **grid-net** is a thin typed layer over z2z: program topics are z2z channels, gossip carries a
  mandatory verified sender, sector and direct messages are request/response protocols 1 and 2,
  and `NodeKey` (a 32-byte ML-DSA-87 seed) replaces the libp2p keypair.
- **Node identity:** the zode's `NodeKey` replaces the libp2p keypair in `NodeIdentity`. The
  zode-bin vault (format v3) stores its seed. Zephyr proposals, votes and certificates are
  ML-DSA-87 signatures, domain-separated, and a validator id is the signer's node id.
- **grid-relayd** is a thin binary over the z2z relay server; the deploy scripts and
  `docs/run-a-relay.md` are current.
- **libp2p, ed25519-dalek, x25519-dalek, curve25519-dalek, snow, rustls, ring and quinn are gone**
  from `Cargo.lock`, and no crate on the `deny.toml` ban list is linked.

### Items Phase 5 left for Phase 4

1. **Batch size:** requests carry up to 4 MiB over z2z. `crates/grid-net/tests/it/large.rs`
   sends ten 330 KiB proved-size entries in one request, directly and through a relay started in
   the test; the zode-level done checks (`crates/zode/tests/it/`) repeat it with real zodes.
2. **Inline verification:** the gossip policy hook (`crates/zode/src/gossip_policy.rs`) only
   decodes the append and verifies its writer signature, so forged gossip is neither delivered
   nor forwarded. Shape-proof verification, the write policy and storage for gossip and for
   inbound sector requests run in `spawn_blocking` behind a semaphore of 4
   (`crates/zode/src/offload.rs`); when it is full, gossip is dropped and counted, and requests
   get a busy error, so proof checks can neither stall the event loop nor queue without bound.
   The p6-gates flood test covers it.
3. **`test-skip-proof-verification`:** still enabled only by the load-test orchestrator. The
   p6-gates check that shipped binaries are built without it is Phase 6 work.

### Decisions

- **Relay:** no AWS/EC2 host exists, so nothing is redeployed or rotated; the code ships no
  default relay address, and the relay path is proven by relays started inside the tests.
- **Channels at the z2z layer are public-mode labels for program topics.** A sector append's own
  mode is in the writer-signed `GossipSectorAppend`; z2z never encrypts channel content.
- **Duplicates carry no strike** (honest forwarding produces them), and forwarding skips the
  original sender as well as the delivering peer (`docs/spec/v0.3.0/z2z.md`).
- **The zode-bin UI to create and join encrypted Interlink channels was not built in Phase 4.**
  The library (`grid_programs_interlink::channel_keys`) and its tests were. Decision (coordinator):
  it is built in Phase 6, before the review package, so the review covers it.

### Known gaps

- A ban on an IP blocks every new connection from it and is checked after the handshake.
- Channel forwarding picks the first six subscribed peers, not a random six.
- A full event queue drops channel messages silently (they are still forwarded).
- A node's own peer record is not pushed to peers when its relay reservation changes, and
  reservations are not renewed automatically.

## Phase 5 decisions (settled before the phase)

Taken from the spike report (`docs/security/p5-stark-spike.md`, prototype in `spikes/p5-stark`)
and confirmed by the coordinator:

- **Prover:** Plonky3 `p3-uni-stark` 0.8.0 with `HidingFriPcs` (ZK mode).
- **Field and hash:** KoalaBear with its degree-5 extension; Keccak-256 for Merkle commitments and
  Fiat-Shamir.
- **FRI:** blowup 32, 50 queries, 16 bits of query proof-of-work and 10 bits of proof-of-work on
  the batching step. That gives 128 bits of *proven* (not only conjectured) security.
- **Crate:** `crates/grid-proof-stark` is built from the spike's modules.
- **Toolchain:** the workspace moves to Rust 1.93 or newer (Plonky3 0.8 needs it).
- **Size limits:** proofs are about 245 KiB, so the batch limits in
  `crates/grid-core/src/sector_protocol.rs` (4 MiB per batch, which fits only about 16 proofs) are
  resized to the measured proof size.
- **Zero-knowledge conditions kept:** salted Merkle commitments; random generators seeded from the
  OS; each commitment opened only once; panics in the verifier caught and treated as rejections;
  the circuit is built from the bucket, never from the proof.

## Phase 5 shape-b design (written before the build)

p5-shape-a proves that an encrypted entry is a well-formed, padded encryption bound to its program
and sector. p5-shape-b adds that the plaintext is a record of the program's schema. This was the
most uncertain milestone, so the design is fixed here first.

### Approach: a fixed layout, not CBOR in the AIR

Parsing CBOR inside the AIR (variable-length headers, major types, map keys, canonical ordering)
would make the statement large and hard to review. Instead, a program that wants proved
conformance declares a **fixed layout** (`grid_core::FixedLayout`) derived from its
`FieldSchema`. An encrypted entry of such a program carries the record in that layout, not as
CBOR. Public entries are unchanged (CBOR, checked by `FieldSchema::validate_cbor`).

- **Elements.** The record is a sequence of 24-bit elements (3 bytes each, little-endian), so the
  content bytes the cipher pads are exactly `3 x` the number of elements. The layout fills the whole
  bucket: its length header is the constant `3 * (12 * blocks - 1)`.
- **Rows.** Every field starts on a 12-element row (one duplex block). Row 0 holds the length header
  and 11 reserved zero elements. A field's unused slots are zero.
- **Field kinds**, from `CborType`:

  | Kind | From | Row content |
  | --- | --- | --- |
  | `U64` | `UnsignedInt` (and `NegativeInt` as its magnitude) | 3 limbs of 24, 24 and 16 bits |
  | `Bool` | `Bool` | 1 element in {0, 1} |
  | `Bytes(rows)` / `Text(rows)` | `ByteString` / `TextString` | a length element, then data elements over `rows` rows |

  `Array`, `Map` and `Null` fields are not supported in fixed layouts.
- **Optional fields** start their row with a presence element in {0, 1}; when it is 0 every other
  element of the row is 0 (for a byte field this forces length 0, and with it all its data).
- **Variable fields** declare their size in rows; the capacity is
  `3 * (12 * rows - 1 - presence)` bytes, so the length bound is exact. The last field may take
  `Rest`: every row left in the bucket. A layout therefore instantiates differently per bucket, and
  the prover picks the smallest bucket the record fits.
- **Schema binding.** `schema_hash` is `SHA-256("grid/fixed-layout/v1" || canonical CBOR of the
  layout)`. The zode takes the layout from the program's rules, never from the proof; the proof's
  `schema_hash` must equal it, and the hash is also absorbed into the transcript domain separator.

### Constraints added to the shape AIR

All data rows get, per plaintext slot (12 per row):

- **Range:** 24 bit columns with `pt = sum(bit_i * 2^i)` and boolean bits. Every plaintext element is
  below `2^24`, which also closes the spike's gap (content elements other than the boundary element
  were not range-checked).
- **Byte flags:** three boolean witness columns `z0, z1, z2` ("byte k is zero"), with
  `bit_i * z_(i/8) = 0` and `z0 => z1 => z2`. `allowed = 3 - z0 - z1 - z2` is how many low bytes
  of the element may be non-zero.

The layout turns into periodic columns (built by the verifier from the bucket and the layout):

- **Fixed slots** pin the byte flags to constants: U64 limbs allow 3, 3 and 2 bytes, reserved and
  unused slots allow 0, and Bool and presence slots allow 1 byte with bits 1..7 also zero.
- **Presence rows:** `(1 - pt_0) * pt_j = 0` for the rest of the row.
- **Variable fields:** two columns carried through the field's rows, `FLEN` (the length element)
  and `FACC` (the running sum of `allowed` over the data slots). On the field's last row
  `FLEN = FACC`. Across consecutive data elements `z2_j => z0_(j+1)`, so the allowed bytes are a
  prefix of exactly `FLEN` bytes: no stray byte after the field and no length beyond the capacity.
- **Header:** the length header equals the layout's constant, so the existing padding constraints
  force everything after the layout to zero.

Entries of programs without a layout keep the shape-a statement (empty `schema_hash`), which now
also range-checks every element.

### Interlink v2

Encrypted Interlink v2 entries use this layout (`InterlinkDescriptor::fixed_layout`):
`timestamp_ms: U64`, `channel_id: Bytes(2 rows, 69 B)`, `sender_did: Text(2 rows, 69 B)`,
`content: Text(Rest)` (789 B in the 1 KB bucket, 3849 B in the 4 KB bucket). `ZMessage` converts to
and from the layout record in the interlink program; the SDK seals and opens through it. Public
entries stay CBOR.

### Not proved

- UTF-8 validity of `Text` fields; readers still check it when decoding.
- Any rule beyond the type and length (for example that `sender_did` is a DID); the writer
  signature and the readers cover those.

### Decisions

- Fixed layout instead of in-AIR CBOR parsing (the safe, conventional option the spike recommends).
- Fields are row-aligned; the wasted slots cost nothing in the trace, which is fixed-size anyway.
- Variable fields are sized in rows so the AIR's bound is exactly the declared maximum.
- One layout per program, instantiated per bucket through a `Rest` field.
- Range checks use bit columns (no lookup argument in `p3-uni-stark`); this widens the trace by
  about 330 columns, so proofs grow and the size limits are re-measured in this step.

## Phase 5 record

### What landed

- **p5-shape-a (q17).**
  - New `crates/grid-proof-stark`, built from the spike. It uses Plonky3 `p3-uni-stark` 0.8.0 with
    `HidingFriPcs`, KoalaBear with its quintic extension, and Keccak-256 Merkle trees with salted
    leaves and Fiat-Shamir. FRI uses blowup 32, 50 queries, 16 bits of query proof-of-work and 10
    on batching. A test asserts at least 128 proven bits for both buckets.
  - ChaCha20 is seeded from the OS and a fresh configuration is built per proof; `seed_from_u64`
    appears only in tests.
  - Prover and verifier panics are caught and count as errors or rejections. Proof bytes are
    bounded before they are decoded.
  - The bucket comes from the blob length, and the AIR is built from the bucket alone.
  - The 32-byte `SectorKey` is expanded with HKDF-SHA-512 into 12 elements. The sector is bound as
    a domain-separated SHA-256 of the sector id.
  - `ProofSystem` is now `{ None, Stark }`. The `grid-proof` trait verifies a `ShapeStatement`
    built from the append; the registry dispatches on the system the program's rules require, and a
    proof claiming another system is rejected. `NoopVerifier` is gone.
  - The zode refuses proofs on programs that take none, and stores proof metadata without the proof
    bytes.
  - Deleted: `grid-proof-groth16`, `ensure_keys`/`proof_keys`, the BN254 Poseidon module in
    `grid-crypto`, Zephyr's Groth16 spend circuit (it never ran) and every `ark-*` crate.
  - Workspace `rust-version = 1.93`, with `opt-level = 3` for the `p3-*` crates in dev and test
    builds.
  - `deny.toml` drops the `derivative` and `tracing-subscriber` 0.2 ignores. The `paste` ignore
    stays, because libp2p still pulls it in.
- **p5-shape-b (q18).** Schema conformance through fixed record layouts (design above).
  - `grid_core::FixedLayout` and `LayoutPlan` encode records canonically.
  - The shape AIR range-checks every plaintext element to 24 bits and enforces the layout's types,
    presence flags and exact field lengths. The layout hash is the proof's `schema_hash` and is
    absorbed into the transcript.
  - Interlink v2 encrypted entries use `InterlinkDescriptor::fixed_layout()` in the zode rules, the
    interlink program and the SDK (`interlink_seal_and_prove`, `sector_decrypt_and_verify`).
- **p5-zephyr-spend.** `grid_proof_stark::spend` proves a spend with one input and two outputs:
  - `pk = H_PK(s)`, `C = H_NOTE([v, r], pk)` and `N = H_NULL(s, C)`, as Poseidon2-24 sponges with
    48-byte digests;
  - u64 values as bit-decomposed 16-bit limbs, with exact limb-wise conservation (no wraparound);
  - a hash of the outputs and their note data bound into the transcript.

  Transactions carry 48-byte commitments and nullifiers, and `public_signals` is gone: the public
  values are the transaction's own fields. `SpendChecker` verifies every spend at ingest (on
  `spawn_blocking`) and every transaction of a proposal (with a bounded cache of verified
  transactions), so a transaction without a valid proof never reaches the mempool or a block.
  `skip_proof_verification` defaults to `false` and works only in builds with the
  `test-skip-proof-verification` feature; otherwise the service refuses to start.

### Measurements (release, laptop-class 4-core VM)

| Proof | Size | Prove | Verify |
| --- | --- | --- | --- |
| Shape, shape-a AIR (531 columns) | 240-248 KiB | 90-115 ms | 35-42 ms |
| Shape with range and layout columns (shape-b, 857 columns), 1 KB and 4 KB | 320-326 KiB | 105-150 ms | 33-36 ms |
| Zephyr spend (362 columns) | 202-206 KiB | 60-75 ms | 20-23 ms |

The 1 KB and 4 KB buckets cost the same, as the spike predicted: both use 128 rows because of
the hiding budget.

### Limits

- `MAX_SHAPE_PROOF_BYTES` = 400 KiB, about 23% above the largest shape proof measured. The spend
  verifier uses the same bound.
- `MAX_BATCH_PAYLOAD_BYTES` = 3.5 MiB and now counts entry, proof and writer bytes. That leaves
  room under z2z's 4 MiB `MAX_MESSAGE`, and about 10 proved entries fit in a batch.
  `MAX_BATCH_ENTRIES` stays 64, because it also bounds read-log pages and log-length batches; the
  byte cap is what limits proved batches.
- Zephyr's default `max_block_size` is 8 (about 1.7 MiB of proofs), so a proposal fits the 2 MiB
  gossip limit and the 4 MiB z2z limit.

### Tests for the done criteria

- **No `ark-*` crate in `Cargo.lock`:** checked after each step.
- **Wrong key, wrong sector, malformed padding:** covered in `grid-proof-stark/tests/it/`
  (`api.rs`, `proofs.rs`, `constraints.rs`, `schema.rs`) and in the zode's
  `sector_handler/tests/modes.rs`. Each of these is rejected:
  - a proof attached to a blob under another key;
  - a proof checked against another program or sector, with or without a recomputed hash;
  - the wrong bucket or `size_bucket`, a tampered blob, proof or hash, and an oversized proof;
  - a proof claiming `None` on a STARK program, a plain proof on a layout program and a wrong
    `schema_hash`;
  - malformed padding: a stray byte or element, a wrong, negative or oversized length;
  - malformed records: a wrong type, a non-boolean bool, a length past the capacity, a stray byte
    after a field and an absent field with a value.
- **A Zephyr transaction without a valid proof never enters a block:** covered by
  `grid-services-zephyr` `proof::tests`, `spend_tests.rs` and `tests/mvp_criteria.rs` criterion 5.
  These are rejected:
  - a wrong nullifier, commitment or binding;
  - swapped note data;
  - a tampered, missing or stolen proof;
  - unbalanced or overflowing values, even with a cheating prover.

  A proposal smuggling in such a transaction is rejected.
- **Build and tests:** `cargo build --workspace --all-targets` and `cargo test --workspace` pass
  at every step.

### Decisions

- **Phase 5 decisions:** all kept as written.
- **Sector binding:** the variable-length sector id is bound through a domain-separated SHA-256.
- **Key expansion:** sector keys and spend keys are expanded with HKDF-SHA-512 under distinct
  `info` strings.
- **Proof storage:** zodes verify on ingest and keep only proof metadata, not proof bytes.
- **Proof system choice:** the program's rules choose the proof system and layout, never the proof.
- **`ZodeError::ProofSetup`:** kept, now for building the STARK verifier.
- **Shape-b:** fixed layouts, not CBOR in the AIR; details in the design section above.
- **The feature switch and Cargo feature unification:** the orchestrator, a load generator,
  enables `test-skip-proof-verification`. Cargo feature unification therefore turns the feature on
  in whole-workspace builds. Production binaries built on their own (`zode-bin`, `zode-cli`) do
  not have it, and the setting is off by default everywhere.

### Follow-ups

- Drop the in-AIR ciphertext hash (about 23% smaller shape proofs). This needs a careful
  transcript binding of the blob.
- Add a verify entry point that caches the AIR per layout (it is rebuilt per call today).
- Use a fixed-width proof encoding instead of postcard.
- Move shape-proof verification off the async executor. About 35 ms of synchronous work runs per
  proved append on the sector handler path; Zephyr's ingest already uses `spawn_blocking`, but its
  proposal check does not.
- Until z2z replaces libp2p (Phase 4), libp2p's 1 MiB request-response limit caps a batch append at
  about 3 proved entries. This needs no code change; it goes away with z2z.
- **p6-review package:**
  - the keyed-duplex cipher;
  - the layout AIR;
  - the spend AIR, whose single-permutation `H_PK` and sponge padding conventions need review;
  - the hiding guards (types do not enforce hiding).
- Zephyr: spend keys and notes are library-level only (`grid_proof_stark::spend`,
  `grid_services_zephyr::proof::prove_transaction`); no wallet or client uses them yet.
