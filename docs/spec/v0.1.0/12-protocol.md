# The Grid v0.1.0 — Protocol (v1)

## Purpose

This document defines the v1 protocol: message types, wire format, transport (how store/fetch are sent), discovery, replication semantics, and cryptographic authentication. Implemented in `grid-net` (wire) and used by `zode` and `grid-sdk`.

## Message types

| Message | Direction | Description |
|---------|-----------|-------------|
| **StoreRequest** | Client → Zode | Store a block (ciphertext) and optional head; optional proof; signature + machine DID. |
| **StoreResponse** | Zode → Client | Success or rejection (with error code). |
| **FetchRequest** | Client → Zode | Request block or head by Cid or sector; optionally signed. |
| **FetchResponse** | Zode → Client | Block ciphertext, head, or error. |

All messages may be wrapped in an **envelope** with `program_id`, `version`, and/or topic for routing and validation.

## Wire format

- **Serialization:** Canonical CBOR (same as [11-core-types](11-core-types.md)) for all protocol messages.
- **Consistency:** Same CBOR library and deterministic encoding as core types and storage.

### StoreRequest

```rust
pub struct StoreRequest {
    pub program_id: ProgramId,
    pub cid: Cid,
    pub ciphertext: Vec<u8>,
    pub head: Option<Head>,
    pub proof: Option<Vec<u8>>,
    pub key_envelope: Option<KeyEnvelope>,  // wrapped SectorKey(s) for recipients
    // --- signing fields ---
    pub machine_did: String,                // did:zid: fingerprint DID of the signing machine
    pub signature: Signature,               // ML-DSA-87 (1 + 4,627 B)
}
```

### Signed payload

- **What is signed:** canonical CBOR encoding of `(program_id, cid, optional head hash, timestamp)` — prevents replay and binds the signature to the content.
- **Signature format:** `Signature` from `zid`: an algorithm id byte (1 = ML-DSA-87) followed by the 4,627-byte ML-DSA-87 signature, via `Signature::to_bytes()`/`from_bytes()`. Within CBOR protocol messages it is a CBOR byte string. There is no classical signature and no fallback.
- **Verification:** Zodes verify via `MachinePublicKey::verify(msg, sig)` (ML-DSA-87). `machine_did` is a `did:zid:` fingerprint, so it names the key but does not contain it; the verifier needs the full `MachinePublicKey` and checks that its fingerprint matches the DID (see [10-crypto](10-crypto.md) for DID encoding).
- **Message authenticity:** Interlink and ZID payloads carry no inner signature (an ML-DSA-87 signature does not fit their 4 KB proof bucket). Every sector append, direct or gossiped, carries the ML-DSA-87 writer signature outside the ciphertext instead; see [Sector append authentication](#sector-append-authentication).
- **Wire cost:** a signature adds about 4.6 KB per signed message; a signed key-envelope entry (suite 1) adds about 6.3 KB per recipient. The sector ciphertext itself is typically much larger.

### Sector append authentication

Sector appends (`/grid/sector/2.0.0`, RPC `sector.append` / `sector.batchAppend`, and `GossipSectorAppend`) carry `mode: ChannelMode` (`Encrypted = 1`, `Public = 2`) and `writer: Option<WriterSignature>` (`key`: encoded `IdentityVerifyingKey`, `signature`: encoded `Signature`). Full rules in [16-sector-append-protocol](16-sector-append-protocol.md) sections 3.6 and 3.7.

- **Signed bytes:** `b"grid:append:v1" || program_id (32) || mode (1) || u64 BE len || sector_id || u64 BE len || entry`. The signature cannot move to another program, sector, mode or entry.
- **Required on every remote append:** network requests, RPC calls and gossip. A missing, malformed or invalid writer is rejected with `ErrorCode::WriterUnauthorized` (gossip is dropped). Only in-process service appends (`Local` origin) may omit it, until the node gets its own ML-DSA key in Phase 4.
- **Check order:** access, size, mode, writer, write policy, then the shape proof (encrypted) or the field schema (public), then quota.
- **Write policies:** `OwnerOnly` (ZID): the sector id must be `sector_id_for_owner(writer_did) = SHA-256("did/" || writer_did)`, where `writer_did` is the fingerprint DID of the writer key. `Authenticated` (Interlink and the default): any writer whose signature verifies, subject to the program quota.
- **Error codes:** `PolicyReject` (mode not allowed, program or sector not served), `WriterUnauthorized` (writer missing or invalid, or refused by the policy), `InvalidPayload` (too large, schema violation, proof on a public entry), `ProofInvalid`, `StorageFull` (quota).
- **Reads:** `SectorReadLogResponse.writers` is parallel to `entries` (empty when no entry has a writer). Readers verify each writer and compare its DID with the sender named inside the message.

### StoreResponse

```rust
pub struct StoreResponse {
    pub ok: bool,
    pub error_code: Option<GridError>,  // if !ok
}
```

### FetchRequest

```rust
pub struct FetchRequest {
    pub program_id: ProgramId,
    pub by_cid: Option<Cid>,
    pub by_sector_id: Option<SectorId>,
    // Optional signing (lower priority; Zode may serve anyone)
    pub machine_did: Option<String>,
    pub signature: Option<Signature>,
}
```

### FetchResponse

```rust
pub struct FetchResponse {
    pub ciphertext: Option<Vec<u8>>,
    pub head: Option<Head>,
    pub error_code: Option<GridError>,
}
```

### Head updates

`Head` gains an optional `signature: Signature` (ML-DSA-87) field so head lineage has cryptographic attribution. Field names match the canonical definition in [11-core-types](11-core-types.md):

```rust
pub struct Head {
    pub sector_id: SectorId,
    pub cid: Cid,
    pub version: u64,
    pub program_id: ProgramId,
    pub prev_head_cid: Option<Cid>,
    pub timestamp_ms: u64,
    // --- added for protocol ---
    pub signature: Option<Signature>,  // ML-DSA-87, signed by the updating machine
}
```

### Verification policy

Zodes can optionally verify `signature` against `machine_did` if they track known identities via ZID:

- **Strict mode:** reject unsigned StoreRequests.
- **Permissive mode:** accept unsigned StoreRequests (default for v0.1.0).

Policy is configurable per Zode.

## Transport

- **Discovery:** See [Discovery](#discovery). Clients discover Zode peers via bootstrap list, config, DHT, or mDNS.
- **Connection:** libp2p + QUIC. Handshake/identify as per libp2p.
- **Store / Fetch:** Sent as **request-response** over libp2p request-response protocol. Topic (GossipSub) is used for **subscription** and possibly for broadcast/announce; actual store/fetch payloads use request-response so the client gets a direct StoreResponse/FetchResponse.
- **Topic usage:** Zodes subscribe to `prog/{program_id}` (see [03-programs-and-topics](03-programs-and-topics.md)). Requests may be routed or validated using program_id; topic subscription does not replace request-response for store/fetch.

## Discovery

- **Bootstrap peers:** Configurable list of multiaddrs (e.g. in config file or env). Client and Zode can use bootstrap to find the network.
- **Config file:** Zode and SDK config may include `bootstrap_peers: Vec<Multiaddr>`.
- **DHT / mDNS:** Optional; implementation may use libp2p Kademlia DHT or mDNS for peer discovery. Not mandated for v0.1.0; bootstrap list is sufficient.
- **Connect API:** `connect(bootstrap_peers, config) -> Result<Connection, Error>` (conceptual). SDK uses this to connect to Zodes before sending store/fetch.

## Replication semantics

- **Replication factor R:** Client chooses R (e.g. number of Zodes to store to). Passed as parameter in SDK (see [09-sdk](09-sdk.md)).
- **Partial success:** Semantics are **at least one success** for store: if at least one of R Zodes accepts, the client may consider the store successful. Optional stricter mode "all R" can be implementation-defined.
- **Fetch:** Client may fetch from any Zode that has the Cid; no consensus. First successful FetchResponse wins (or implementation-defined strategy).

## Interfaces (summary)

- **Message structs:** `StoreRequest`, `StoreResponse`, `FetchRequest`, `FetchResponse` (and optional envelope).
- **Serialization:** `encode_canonical` / `decode_canonical` (CBOR).
- **Discovery:** `bootstrap_peers` in config; `connect(peers, config)` in `grid-net` API.
- **Send/receive:** Implemented in `grid-net`; Zode and SDK use the same API (send store request, receive store response, etc.).

## Sequence diagrams

### Client store (signed, to R Zodes)

```mermaid
sequenceDiagram
    participant C as Client
    participant Z1 as Zode 1
    participant Z2 as Zode 2
    C->>C: Sign(program_id, cid, head_hash, timestamp)
    C->>Z1: StoreRequest + Signature + machine_did
    C->>Z2: StoreRequest + Signature + machine_did
    Z1->>Z1: Verify signature (if strict)
    Z2->>Z2: Verify signature (if strict)
    Z1-->>C: StoreResponse
    Z2-->>C: StoreResponse
```

### Client fetch (by Cid)

```mermaid
sequenceDiagram
    participant C as Client
    participant Z as Zode
    C->>Z: FetchRequest(by_cid)
    Z-->>C: FetchResponse(ciphertext/head or error)
```

### Discovery flow

```mermaid
sequenceDiagram
    participant C as Client
    participant Config as Config
    participant Net as grid-net
    Config->>Net: bootstrap_peers
    Net->>Net: connect to peers
    Net-->>C: Connection ready
```

## Implementation

- **Crate:** `grid-net`. Implements wire format, request-response, and discovery; used by `zode` and `grid-sdk`.
- **06-zode and 09-sdk** reference this spec for message shapes and replication semantics.
- **Signing:** `zid` types (`Signature`, `MachineKeyPair`, `MachinePublicKey`) are used for request signing and verification. SDK signs via `MachineKeyPair::sign()`; Zodes verify via `MachinePublicKey::verify()`. See [10-crypto](10-crypto.md) for full API.
