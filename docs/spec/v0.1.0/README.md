# GRID specifications, v0.1.0 (historical)

v0.1.0 is the historical, pre-post-quantum design of the GRID. It used libp2p (QUIC, Noise,
GossipSub, Kademlia), Ed25519 and X25519 in hybrid with ML-DSA-65 and ML-KEM-768, `did:key`
identifiers, and Groth16 shape proofs over BN254. None of that exists in the code any more.

It is superseded by [v0.3.0](../v0.3.0/README.md). These files are kept as a record and are not
updated; where they disagree with v0.3.0 or with the code, v0.3.0 and the code are right.

| v0.1.0 file | Replaced by |
| --- | --- |
| [00-overview.md](00-overview.md) | [grid-protocol.md](../../grid-protocol.md) §1 |
| [01-architecture.md](01-architecture.md) | [grid-protocol.md](../../grid-protocol.md) and the crate table in the top-level `README.md` |
| [02-storage.md](02-storage.md) | [sector-protocol.md](../v0.3.0/sector-protocol.md#storage-layout) |
| [03-programs-and-topics.md](03-programs-and-topics.md) | [grid-protocol.md](../../grid-protocol.md) §4 and §9; [sector-protocol.md](../v0.3.0/sector-protocol.md#program-rules) |
| [04-proof.md](04-proof.md) | [proofs.md](../v0.3.0/proofs.md) |
| [05-standard-programs.md](05-standard-programs.md) | [sector-protocol.md](../v0.3.0/sector-protocol.md#standard-programs); [grid-protocol.md](../../grid-protocol.md) §14 |
| [06-zode.md](06-zode.md) | [grid-protocol.md](../../grid-protocol.md) §15; [run-a-zode.md](../../run-a-zode.md) |
| [07-zode-cli.md](07-zode-cli.md) | [run-a-zode.md](../../run-a-zode.md) |
| [08-zode-bin.md](08-zode-bin.md) | [run-a-zode.md](../../run-a-zode.md) |
| [09-sdk.md](09-sdk.md) | [build-a-program.md](../../build-a-program.md) and `crates/grid-sdk` |
| [10-crypto.md](10-crypto.md) | [crypto.md](../v0.3.0/crypto.md) |
| [11-core-types.md](11-core-types.md) | [grid-protocol.md](../../grid-protocol.md) §3 and §4; `crates/grid-core` |
| [12-protocol.md](12-protocol.md) | [z2z.md](../v0.3.0/z2z.md) and [sector-protocol.md](../v0.3.0/sector-protocol.md) |
| [13-mailbox-protocol.md](13-mailbox-protocol.md) | [sector-protocol.md](../v0.3.0/sector-protocol.md) (the key-value mailbox model was dropped for append-only logs) |
| [13-sector-requirements.md](13-sector-requirements.md) | [sector-protocol.md](../v0.3.0/sector-protocol.md) |
| [14-dht-discovery.md](14-dht-discovery.md) | Removed. Discovery is bootstrap peers plus signed peer exchange: [z2z.md](../v0.3.0/z2z.md#peers-and-relay) |
| [15-network-visualization.md](15-network-visualization.md) | Not respecified; the `zode-bin` code is the reference |
| [16-sector-append-protocol.md](16-sector-append-protocol.md) | [sector-protocol.md](../v0.3.0/sector-protocol.md) |
