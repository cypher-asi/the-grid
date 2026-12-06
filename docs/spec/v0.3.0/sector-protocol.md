# Sector protocol (v0.3.0)

This document specifies how clients and zodes read and write sector logs: the messages, the
channel modes, writer signatures, per-program rules, the order of checks, error codes, limits,
gossip replication and the local JSON-RPC interface. The code is the reference:
`crates/grid-core/src/sector_protocol.rs`, `crates/grid-core/src/writer.rs`,
`crates/zode/src/config.rs` and `crates/zode/src/sector_handler/`.

Keys and signatures are specified in [crypto.md](crypto.md), proofs in [proofs.md](proofs.md) and
the transport in [z2z.md](z2z.md).

## Model

- A **program** is identified by `program_id = SHA-256(canonical CBOR of its descriptor)`.
- A **sector** is an append-only log of entries, identified by `(program_id, sector_id)`.
  Entries are indexed 0, 1, 2, and so on. Stored sector ids are exactly 32 bytes; RocksDB refuses
  other lengths, and the zode answers `InvalidPayload`.
- Every entry is written in one **channel mode**, fixed per channel:

  | Value | Mode | Entry | Shape proof |
  | --- | --- | --- | --- |
  | `1` | encrypted | ciphertext under a channel key | as the program requires |
  | `2` | public | plaintext canonical CBOR, checked against the program's schemas | never |

  The mode is part of the signed append, and programs that support both modes put it in their
  sector ids, so the encrypted and public sectors of a channel never coincide.
- Every entry has a **writer**: the ML-DSA-87 key that signed the append. Zodes store the writer
  next to the entry and return it on reads.

## Transport

All bodies are canonical CBOR (RFC 8949 deterministic encoding), decoded strictly.

| Use | z2z mechanism | Identifier |
| --- | --- | --- |
| Sector requests and responses | request/response | application protocol `1` (`PROTOCOL_SECTOR`) |
| Direct messages between services | request/response | application protocol `2` (`PROTOCOL_DIRECT`) |
| Gossip replication | public channel | channel name `prog/<program_id hex>` |

The sender of a request or gossip message is always the handshake-authenticated peer. A request
body may be up to `z2z::MAX_REQRES_BODY` (4 MiB minus the request header); a gossip body up to
2 MiB (`grid_net::MAX_GOSSIP_BODY`). z2z channels at this layer are public-mode labels: z2z never
encrypts channel content, and a sector append's own mode is inside the signed
`GossipSectorAppend`.

## Requests and responses

```text
SectorRequest  = Append | ReadLog | LogLength | BatchAppend | BatchLogLength
               | KvGet | KvPut | KvDelete | KvContains | KvPrefixScan
SectorResponse = the same variants, one response per request variant
```

The `Kv*` variants are for services inside the zode only; see [Service KV](#service-kv).

### Append

`SectorAppendRequest`:

| Field | Type | Notes |
| --- | --- | --- |
| `program_id` | bytes (32) | |
| `sector_id` | bytes | 32 bytes in practice |
| `entry` | bytes | ciphertext or plaintext CBOR, by `mode` |
| `shape_proof` | optional `ShapeProof` | omitted when absent; see [proofs.md](proofs.md#shapeproof-on-the-wire) |
| `mode` | u8 | `1` encrypted, `2` public |
| `writer` | optional `WriterSignature` | `{ key, signature }`; required except for in-process services |

`SectorAppendResponse`: `ok` (bool), `index` (u64, on success), `error_code` (on failure).

### ReadLog

`SectorReadLogRequest`: `program_id`, `sector_id`, `from_index` (u64), `max_entries` (u32, capped
at 64).

`SectorReadLogResponse`: `entries` (byte strings in index order), `writers` (one optional
`WriterSignature` per entry, parallel to `entries`; omitted when no returned entry has a writer),
`error_code`. A missing sector or a `from_index` past the end gives an empty list, not an error.
Readers verify writers themselves (`grid_sdk::verify_writer`). Zodes do not return proof bytes;
they verify proofs on ingest and keep only proof metadata.

### LogLength

`SectorLogLengthRequest`: `program_id`, `sector_id`. Response: `length` (0 for a missing sector),
`error_code`.

### BatchAppend

`SectorBatchAppendRequest`: `program_id` and `entries`, each a `SectorBatchAppendEntry` with
`sector_id`, `entry`, `shape_proof`, `mode` and `writer` as in Append. The response has one
`SectorAppendResult { ok, index, error_code }` per entry, in order.

### BatchLogLength

`SectorBatchLogLengthRequest`: `program_id`, `sector_ids`. The response has one
`SectorLogLengthResult { length, error_code }` per sector id, plus a batch-level `error_code`.
The sector filter applies per sector id.

## Limits

| Limit | Value | Error |
| --- | --- | --- |
| Entries per batch, sector ids per batch length query, entries per ReadLog page | 64 (`MAX_BATCH_ENTRIES`) | `BatchTooLarge` (ReadLog is capped instead) |
| Bytes per batch append: entries, proof bytes and writer keys and signatures | 3.5 MiB (`MAX_BATCH_PAYLOAD_BYTES`) | `BatchTooLarge` |
| Entry size | 256 KiB by default (`SectorLimitsConfig::max_slot_size_bytes`) | `InvalidPayload` |
| Shape proof bytes | 400 KiB (`MAX_SHAPE_PROOF_BYTES`), checked before decoding | `ProofInvalid` |
| Stored bytes per program | 1 GiB by default; see [Quotas](#quotas) | `StorageFull` |

About ten STARK-proved entries fit in one batch.

## Writer signatures

A writer signs

```text
"grid:append:v1" || program_id (32) || mode (1) || u64 BE len || sector_id || u64 BE len || entry
```

with ML-DSA-87 and attaches `WriterSignature { key: encoded IdentityVerifyingKey, signature:
encoded Signature }` ([crypto.md](crypto.md#writer-signatures)). The mode is signed, so an
encrypted entry cannot be replayed as public or the other way round.

- Appends from the network, from RPC and all gossip must carry a writer.
- In-process services append through `LocalSectorDispatch`, which signs with the node key when
  the service gives no writer. The handler still accepts a local append without a writer (tests,
  and owner-only programs where the owner must sign); a writer a local append does attach is
  verified like any other.

## Program rules

Each program has `ProgramRules` (`crates/zode/src/config.rs`):

| Rule | Meaning |
| --- | --- |
| `write_policy` | `Authenticated`: any valid writer. `OwnerOnly`: see below. |
| `allowed_modes` | encrypted, public, or both |
| `schemas` | a public entry must match one of these `FieldSchema`s (none: not checked) |
| `proof_system` | `None` or `Stark`: the shape proof encrypted entries must carry |
| `layout` | the `FixedLayout` the shape proof must show (only with a proof system) |

**OwnerOnly** (ZID): the sector id must be `SHA-256("did/" || writer DID)`, and a public entry must
decode as a `ZidMessage` whose `owner_did` is the writer and whose `owner_key` has that
fingerprint.

The program's rules, never the proof, choose the proof system and layout. A program the zode has
no rules for gets the default: `Authenticated`, both modes, no schema, no proof. Rules are set in
code (`default_program_rules`); there is no configuration file for them yet.

### Standard programs

| Program | Writers | Modes | Public entries | Encrypted entries |
| --- | --- | --- | --- | --- |
| ZID v1 | owner only | public | ZID schema | not allowed |
| ZID v2 | owner only | encrypted | not allowed | no proof |
| Interlink v1 | any writer | both | Interlink or channel-key schema | no proof |
| Interlink v2 | any writer | both | Interlink or channel-key schema | STARK proof of the Interlink layout |

The ZID v2 descriptor sets `proof_system: Stark`, but the zode's rules for ZID v2 require no
proof; the rules are what zodes enforce.

Zodes subscribe to ZID v1 and Interlink v2 by default (`DefaultProgramsConfig`). Sector ids of
the standard programs:

| Sector | Id |
| --- | --- |
| ZID records of a DID | `SHA-256("did/" \|\| did)` |
| Interlink channel | `SHA-256("interlink/channel/" \|\| mode (1) \|\| channel_id)` |
| Interlink single message | `SHA-256("interlink/msg/" \|\| mode \|\| channel_id \|\| "/" \|\| timestamp_ms (u64 LE) \|\| "/" \|\| sender_did)` |
| Interlink channel key records | `SHA-256("interlink/channel-keys/" \|\| channel_id)` |
| Service `ProgramStore` key `k` | `SHA-256(k)` |

## Check order

The zode checks every append in this order and stops at the first failure.

| # | Check | Error code |
| --- | --- | --- |
| 1 | Program served (in the effective topic set) | `PolicyReject` |
| 2 | Sector allowed by the sector filter | `PolicyReject` |
| 3 | Entry size | `InvalidPayload` |
| 4 | Mode allowed by the program | `PolicyReject` |
| 5 | Writer present (remote and gossip) and signature valid | `WriterUnauthorized` |
| 6 | Write policy | `WriterUnauthorized` (`InvalidPayload` if an owner-only public record does not decode) |
| 7a | Encrypted: the required shape proof is present and verifies; no proof if the program requires none | `ProofInvalid`; an unrequested proof is `InvalidPayload` |
| 7b | Public: no proof, and the entry matches one of the program's schemas | `InvalidPayload` |
| 8 | Per-program quota for the entry plus its encoded writer | `StorageFull` |
| 9 | Storage (including the 32-byte sector id check) | `InvalidPayload`, `StorageFull` |

A batch append first checks the program and the batch limits and fails every entry with the same
code if either fails; then each entry runs checks 2 to 9 on its own.

Cheap structural checks run before the ML-DSA-87 verification, and the write policy needs the
verified writer. Shape-proof verification and storage run on a blocking thread pool behind a
semaphore of 4 jobs (`crates/zode/src/offload.rs`). When all slots are busy, sector requests are
answered at once with `Busy` and gossip is dropped and counted.

## Error codes

Error codes are serialized as CBOR text strings (the variant names).

| Code | Meaning |
| --- | --- |
| `PolicyReject` | program not served, sector filtered, mode not allowed, or a KV request from outside the process |
| `WriterUnauthorized` | writer signature missing, malformed or wrong, or the write policy refuses this writer |
| `InvalidPayload` | entry too large, schema violation, a proof where none belongs, malformed request or storage error |
| `ProofInvalid` | required shape proof missing, oversized, malformed or not verifying |
| `StorageFull` | over the program's quota or out of storage |
| `BatchTooLarge` | over the batch entry or byte limit |
| `Busy` | the zode is at its concurrent-work limit; retry later |
| `NotFound`, `ProgramMismatch`, `SlotOccupied`, `ConditionFailed` | defined on the wire; the sector handler does not return them |

## Quotas

`ProgramQuota` (`crates/zode/src/sector_handler/quota.rs`) counts the bytes stored per program:
each entry plus its canonical-CBOR writer. Proof bytes are not stored, so they are not counted.
Usage is loaded lazily from storage. Every write path reserves before it writes and releases the
reservation on failure or duplicate: direct append, batch append, gossip insert and the gossip
conflict fallback. The default is 1 GiB per program (`DEFAULT_MAX_PER_PROGRAM_BYTES`);
`zode-cli --max-program-bytes` changes it and `0` turns it off. The quota is per zode.

## Gossip replication

Replication is started by the writer's side: after a successful append, the client (or the app
that runs the zode) publishes a `GossipSectorAppend` to `prog/<program_id hex>`. The zode does not
publish on its own after a direct append.

`GossipSectorAppend`: `program_id`, `sector_id`, `index` (the index the first zode assigned),
`payload`, optional `shape_proof`, `mode`, and `writer` (required).

A receiving zode:

1. In the z2z policy hook, before delivery or forwarding: decodes the message strictly, checks
   that the topic is the program's topic and verifies the writer signature. A failure drops the
   message and gives the delivering peer a strike. Topics claimed by a service gossip handler
   (Zephyr) skip this hook; the service validates its own messages.
2. Off the event loop: runs checks 1 to 8 above as a remote append (writer mandatory). Over quota,
   a byte-identical entry already stored at `index` is reported as a duplicate.
3. Stores the entry at `index` if that index is free. If it is taken by the same bytes, the message
   is a duplicate. If it is taken by different bytes (two writers raced), the entry is appended at
   the next free index so it is not lost.

z2z forwards a valid message to at most six subscribed peers; there is no GossipSub mesh.

## Service KV

`KvGet`, `KvPut`, `KvDelete`, `KvContains` and `KvPrefixScan` read and write the `service_kv`
column family, keyed `program_id || key`. Each request carries a `RequestOrigin`: services inside
the zode are `Local`, while network peers and RPC are `Remote`. A KV request from a `Remote` origin
is refused with `PolicyReject` before storage is touched. The JSON-RPC server exposes no KV
methods.

## JSON-RPC

The zode can run a JSON-RPC 2.0 server (`crates/grid-rpc`) for local clients.

- `POST /rpc` with methods `node.status`, `sector.append`, `sector.readLog`, `sector.logLength`,
  `sector.batchAppend` and `sector.batchLogLength`; params are the request structs above as JSON.
  Requests from RPC are `Remote`: writers are mandatory and KV is refused.
- Service routes are mounted on the same server at `/services/<service_id hex>/`.
- The server binds only to loopback addresses; any other bind address is refused at start.
- Every route needs `Authorization: Bearer <token>`; missing or wrong tokens get 401 (constant
  time comparison). Any request with an `Origin` header gets 403. There is no CORS.
- The token is the configured key (at least 16 characters) or, when none is set, 32 random bytes
  as 64 hex characters. The zode writes it owner-only to `<data_dir>/rpc.token`.

## Storage layout

RocksDB column families (`crates/grid-storage`):

| Column family | Key | Value |
| --- | --- | --- |
| `sectors` | `program_id (32) \|\| sector_id (32) \|\| index (u64 BE)` | entry bytes |
| `writers` | same key | canonical CBOR `WriterSignature` |
| `proofs` | same key | canonical CBOR `ShapeProof` with `proof_bytes` emptied |
| `service_kv` | `program_id \|\| key` | value |
| `metadata` | | |

`append` writes at the highest stored index plus one; `insert_at` writes only into a free index.

## Changes from v0.1.0

The PQ hardening (Phases 2 to 5) added, compared with
[v0.1.0/16-sector-append-protocol.md](../v0.1.0/16-sector-append-protocol.md):

- `mode` and `writer` on every append, `writers` on ReadLog, and the per-program rules and check
  order above (Phase 3).
- KV refused from remote origins, mandatory RPC token, loopback-only RPC and per-program quotas
  (Phase 2).
- z2z request/response protocols instead of `/grid/sector/*` libp2p protocols, and gossip on z2z
  channels (Phase 4).
- STARK shape proofs with a 400 KiB proof bound and a 3.5 MiB batch bound counting proofs and
  writers (Phase 5).
