# GRID specifications, v0.3.0

This document records the v0.3 protocol. For current writes and migration reads, see [ZID compatibility](../../zid-compatibility.md).

v0.3.0 is the current design: post-quantum only, after the PQ hardening described in
`docs/security/pq-hardening-plan.md`. It is a clean break from
[v0.1.0](../v0.1.0/README.md): stored entries, vaults and keys from before it are not migrated
and the wire formats do not interoperate.

| Spec | Covers | Code |
| --- | --- | --- |
| [z2z.md](z2z.md) | Transport: node ids and `z2z://` addresses, the ML-KEM-1024 + ML-DSA-87 handshake, records, request/response, signed channels, peer records and exchange, relay | `crates/z2z`, `crates/grid-net` |
| [crypto.md](crypto.md) | zid keys and encodings, fingerprints and `did:zid:` DIDs, node keys, key envelopes, writer signatures, entry encryption, Zephyr consensus signatures, the vault | [standalone ZID](https://github.com/cypher-asi/zid), `crates/grid-crypto`, `crates/zode-bin/src/vault` |
| [sector-protocol.md](sector-protocol.md) | Sector requests and responses, channel modes, writers, program rules, check order, error codes, limits, quotas, gossip replication, local-only KV, JSON-RPC, storage layout | `crates/grid-core`, `crates/zode`, `crates/grid-rpc`, `crates/grid-storage` |
| [proofs.md](proofs.md) | STARK parameters, the shape-proof statement and fixed layouts, verification, what is and is not proved, the Zephyr spend proof | `crates/grid-proof-stark`, `crates/grid-proof` |

Related documents:

- [../../grid-protocol.md](../../grid-protocol.md): the protocol overview, in one document.
- [../grid-service-extensions.md](../grid-service-extensions.md): the service-layer primitives
  (gossip handlers, publish and subscribe, KV, direct messages, node identity, proof registry).
- `docs/security/pq-hardening-plan.md`: the phase records, decisions and known gaps behind this
  design; `docs/security/review/threat-model.md`: the threat model.

Topics not respecified here (program descriptors and ids, CBOR rules, append-only log semantics,
services) are unchanged from v0.1.0 except where these documents say otherwise; the overview in
`grid-protocol.md` describes them as they are now.
