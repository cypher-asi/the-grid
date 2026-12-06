# The Grid v0.1.0 — Sector Append Protocol

Replaces the key-value sector protocol (13-sector-requirements) with an
append-only log model. No backward compatibility with v1 blob put/get.

## 1. Design

Sectors are append-only logs — ordered sequences of individually encrypted
entries indexed 0, 1, 2, ... All operations are append/read. "Single-value"
use cases read the latest entry.

**Core identity:** sector = channel = shared-secret bucket = unit of Zode
subscription.

## 2. Storage Model

### 2.1 Key Layout

RocksDB column family `sectors`, composite key:

```
pid (32 B) || sid (32 B) || index (8 B big-endian)
```

Total key size: 72 bytes. Sector IDs must be exactly 32 bytes; Zodes reject
non-32-byte IDs.

The writer signature of each entry (section 3.6) is stored as canonical CBOR
in the column family `writers`, under the same key. Writer bytes count
towards the program's storage quota.

### 2.2 Operations

| Operation   | Description |
|-------------|-------------|
| `append`    | Find max stored index via reverse-seek, write at next index, return it. |
| `insert_at` | Store at a specific index if absent (idempotent, for gossip replication). |
| `read_log`  | Forward-iterate from `from_index`, return up to `max_entries` values. |
| `log_length` | Reverse-seek to find max index + 1 (0 if empty). |
| `sector_stats` | Full scan: count sectors (unique pid+sid), entries, and total bytes. |
| `list_programs` | Deduplicated forward scan over pid prefix. |
| `list_sectors` | Prefix-iterate over pid, deduplicate sid. |

### 2.3 Trait

```rust
pub trait SectorStore {
    fn append(&self, pid: &ProgramId, sid: &SectorId, entry: &[u8]) -> Result<u64, StorageError>;
    fn insert_at(&self, pid: &ProgramId, sid: &SectorId, index: u64, entry: &[u8]) -> Result<bool, StorageError>;
    fn read_log(&self, pid: &ProgramId, sid: &SectorId, from: u64, max: usize) -> Result<Vec<Vec<u8>>, StorageError>;
    fn log_length(&self, pid: &ProgramId, sid: &SectorId) -> Result<u64, StorageError>;
    fn sector_stats(&self) -> Result<SectorStorageStats, StorageError>;
    fn list_programs(&self) -> Result<Vec<ProgramId>, StorageError>;
    fn list_sectors(&self, pid: &ProgramId) -> Result<Vec<SectorId>, StorageError>;
}
```

## 3. Wire Protocol

Protocol string: `/grid/sector/2.0.0`.

### 3.1 Request/Response

```rust
enum SectorRequest {
    Append(SectorAppendRequest),
    ReadLog(SectorReadLogRequest),
    LogLength(SectorLogLengthRequest),
    BatchAppend(SectorBatchAppendRequest),
    BatchLogLength(SectorBatchLogLengthRequest),
}
```

Responses mirror request variants 1:1.

### 3.2 Batch Limits

- Maximum **64 entries** per batch.
- Maximum **4 MB total payload** per batch.

### 3.3 Single Append

Fields: `program_id`, `sector_id`, `entry`, optional `shape_proof`, `mode`
(`ChannelMode`), optional `writer` (`WriterSignature`). Batch entries
(`SectorBatchAppendEntry`) carry the same `mode` and `writer` fields.
Response: `ok`, `index` (assigned), optional `error_code`.

### 3.4 ReadLog

Fields: `program_id`, `sector_id`, `from_index`, `max_entries`.
Response: `entries` (byte arrays), `writers` (`Vec<Option<WriterSignature>>`,
parallel to `entries`; empty when no entry has a writer), optional
`error_code`. Readers verify each writer themselves (section 3.6).

### 3.5 LogLength

Fields: `program_id`, `sector_id`.
Response: `length`, optional `error_code`.

### 3.6 Channel Modes and Writer Signatures

```rust
#[repr(u8)]
enum ChannelMode { Encrypted = 1, Public = 2 }   // CBOR: the u8; other values rejected

struct WriterSignature {
    key: Vec<u8>,        // zid IdentityVerifyingKey encoding: alg byte || ML-DSA-87 key
    signature: Vec<u8>,  // zid Signature encoding: alg byte || ML-DSA-87 signature
}
```

- **Encrypted:** `entry` is ciphertext under the channel key. A program that
  requires a proof system needs a `shape_proof`.
- **Public:** `entry` is plaintext canonical CBOR, readable by anyone. It
  carries no shape proof and is checked against the program's field schema.
- The mode is bound into the sector id (Interlink:
  `SHA-256("interlink/channel/" || mode || channel_id)`), so a channel's
  encrypted and public logs are different sectors.

The writer signs, with ML-DSA-87 (`grid_crypto::sign_append`):

```
"grid:append:v1" || program_id (32) || mode (1)
  || u64 BE len || sector_id || u64 BE len || entry
```

Verification (`grid_crypto::verify_append`) decodes the key and signature
strictly and returns the writer's fingerprint; the writer's DID is
`fingerprint.to_did()`.

### 3.7 Append Checks

Every append path (single, batch, gossip) checks, in this order:

1. **Access:** program subscribed, sector allowed by the sector filter.
2. **Size:** entry within the size limit.
3. **Mode:** the program allows the mode.
4. **Writer:** a remote append (network request, RPC call, gossip message)
   must carry a writer that verifies. **Local exception:** appends from
   in-process services may omit it until the node gets its own ML-DSA key
   in Phase 4; a local append that carries a writer is verified.
5. **Write policy:**
   - `Authenticated`: any valid writer.
   - `OwnerOnly`: the sector id must be
     `sector_id_for_owner(writer_did) = SHA-256("did/" || writer_did)`;
     a public entry must also be a ZID record whose `owner_did` is the
     writer.
6. **Content:** encrypted entries get the program's shape proof check;
   public entries must carry no proof and match the field schema.
7. **Quota:** the entry and writer bytes fit the program's quota.

| Program | Modes | Policy | Content check |
|---------|-------|--------|---------------|
| ZID v1 | Public | OwnerOnly | ZID field schema |
| ZID v2 | Encrypted | OwnerOnly | none |
| Interlink v1 | both | Authenticated | schema (public) |
| Interlink v2 | both | Authenticated | Groth16 proof (encrypted), schema (public) |
| others | both | Authenticated | none |

Error codes:

| Failure | `ErrorCode` |
|---------|-------------|
| not subscribed, sector filtered, mode not allowed | `PolicyReject` |
| writer missing, malformed or invalid; policy refuses the writer | `WriterUnauthorized` |
| entry too large, schema violation, proof on a public entry | `InvalidPayload` |
| proof missing or invalid | `ProofInvalid` |
| over quota | `StorageFull` |

## 4. Gossip

### 4.1 GossipSectorAppend

```rust
struct GossipSectorAppend {
    program_id: ProgramId,
    sector_id: SectorId,
    index: u64,
    payload: Vec<u8>,
    shape_proof: Option<ShapeProof>,
    mode: ChannelMode,
    writer: Option<WriterSignature>,   // required: gossip is always remote
}
```

Published to `prog/{pid_hex}` on successful local append.

### 4.2 Receiving Zode Behavior

1. Run the append checks of section 3.7. Gossip is remote, so a message
   without a valid writer is dropped.
2. `insert_at(pid, sid, index, payload)` — store if index absent
   (idempotent), with its proof and writer.

## 5. Sector Filter

```rust
enum SectorFilter {
    All,
    AllowList(HashSet<SectorId>),
}
```

Per-Zode filter applied after program-level topic check. Default: `All`.
Handler checks filter before append, read_log, and gossip acceptance.
Unsubscribed sectors are silently dropped.

## 6. Chat (Interlink) Integration

- One sector per channel and mode; sector ID derived from
  `ChannelId::sector_id(mode)`.
- `send_message`: encrypt and prove → sign the ciphertext with the user's
  machine key (`ChannelMode::Encrypted`) → `storage.append` plus the proof
  and writer → publish `GossipSectorAppend` with the assigned index, mode
  and writer.
- Background updater: poll `log_length()`, fetch new entries via
  `read_log(pid, sid, known_len, 64)`, decrypt each, verify its stored
  writer (`grid_sdk::sector_decrypt_and_verify`), send to UI with the
  signature status.
- Catch-up stores the `writers` from a peer's ReadLog next to the entries.
- No per-message sector IDs; no read-modify-write.

## 7. Storage UI

- Sector displayed as collapsible log with entry count: `"abc123... (42 entries)"`.
- Each entry shown as sub-item with index, size, and hex/text preview.
- Stats show both sector count and total entry count.

## 8. Crate Responsibilities

| Crate | Changes |
|-------|---------|
| `grid-storage` | New `SectorStore` trait (append/insert_at/read_log/log_length). New key layout. |
| `grid-core` | `ChannelMode`, `WriterSignature`, `append_signing_bytes`, `GossipSectorAppend`, `SectorAppendRequest/Response`, `SectorReadLogRequest/Response`, `SectorLogLengthRequest/Response`, batch variants. |
| `zode` | Handler dispatches append/read_log/log_length. Gossip decodes `GossipSectorAppend`, stores via `insert_at`. `SectorFilter` in config. |
| `zode-bin` | Chat uses single sector per channel. Updater polls `log_length`. Storage UI shows log entries. |
| `grid-sdk` | `sector_append_encrypted`, `sector_append_public`, `sector_read_log`, `sector_log_length` replace `sector_store`/`sector_fetch`. |

## 9. Removed

- `put` / `get` / `batch_put` / `batch_get` storage operations.
- `SectorStoreRequest` / `SectorFetchRequest` / `SectorBatchStoreRequest` / `SectorBatchFetchRequest`.
- `GossipSector` (replaced by `GossipSectorAppend`).
- `SectorBatchEntry`, `SectorPutResult` types.
- `StorageError::SlotOccupied`, `StorageError::ConditionFailed`.
- `overwrite` / `expected_hash` fields (no CAS semantics).
