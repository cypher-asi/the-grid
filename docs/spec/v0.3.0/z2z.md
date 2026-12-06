# z2z wire protocol (v0.3.0)

z2z is the GRID's post-quantum transport. It replaces libp2p (PQ hardening Phase 4,
`docs/security/pq-hardening-plan.md`). This document comes before the code; the crate
`crates/z2z` implements it.

## Principles

- Post-quantum only: ML-KEM-1024 for key agreement, ML-DSA-87 for authentication,
  HKDF-SHA-512 and ChaCha20-Poly1305. No classical fallback.
- No anonymous traffic: every connection is bound to a verified ML-DSA-87 key, and every channel
  message is signed by its sender.
- Everything is bounded: frame and message sizes, queues, caches, pending handshakes and peer
  tables all have hard limits, and a limit hit drops data instead of growing memory.
- Payloads are opaque bytes. Typed CBOR stays in `grid-net`.

## Identities and addresses

- A **node id** is the 32-byte fingerprint of the node's ML-DSA-87 verifying key:
  `SHA3-256("zid:fingerprint:v2" || 0x01 || vk)`, the same function as `zid::Fingerprint`, so a
  node id equals the machine key's DID fingerprint.
- Display form: lowercase hex, 64 characters.
- Direct address: `z2z://<node_id hex>@<host>:<port>`. Host is an IP literal (IPv6 in brackets)
  or a DNS name.
- Relayed address: `z2z://<target node_id hex>@relay/<relay node_id hex>@<host>:<port>`.
- Parsing is strict: node ids are exactly 64 lowercase hex characters, the port is decimal
  `1..=65535` without sign or leading zeros, DNS names are LDH labels of 1 to 63 characters
  (at most 253 in total), an all-digits-and-dots host must be a valid IPv4 literal, and nothing
  may follow the port.
- A dialer always knows the node id it expects and refuses any responder with a different key.

## Constants

| Name | Value |
| --- | --- |
| `SUITE_V1` | `1` = ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-512 + ChaCha20-Poly1305 |
| `MAX_FRAME` | 16 KiB of plaintext per record |
| `MAX_MESSAGE` | 4 MiB per reassembled message |
| `HANDSHAKE_TIMEOUT` | 10 s |
| `MAX_PENDING_HANDSHAKES` | 64 per listener |
| `HANDSHAKES_PER_IP` | 8 per 10 s window |
| `REKEY_AFTER` | 2^20 records or 1 GiB of ciphertext per direction key, whichever comes first |
| `KEEPALIVE` | 20 s idle; the connection closes after 60 s without traffic |

## Handshake

All handshake messages are length-prefixed (u32 big-endian) and at most 16 KiB; a larger prefix
fails before the body is read. Every message has a fixed length (Hello 1601, Accept 1600,
Auth_R and Auth_I 7235 bytes) and any other length fails. `I` is the initiator (dialer), `R` the
responder. `H` is SHA3-256 over the transcript so far: the exact bytes of every handshake message
as sent (sealed messages as ciphertext), without the length prefixes, in order.

Sealing uses ChaCha20-Poly1305 with the 12-byte nonce `0u32 || 0u64` and no associated data; each
handshake key seals exactly one message. Signatures are raw 4627-byte ML-DSA-87 signatures
(FIPS 204, empty context); keys are 2592-byte encoded ML-DSA-87 verifying keys and are decoded
strictly (exact length, canonical encoding). Each HKDF expansion yields one 32-byte key.

1. **I to R, Hello:** `suite (1) || nonce_i (32) || ek_i (1568)`, a fresh ephemeral ML-KEM-1024
   encapsulation key. R checks the suite before the length and rejects a non-canonical `ek_i`.
2. **R to I, Accept:** `ct (1568) || nonce_r (32)`, the encapsulation to `ek_i`. Both sides now
   hold the shared secret `ss`.
3. Handshake keys: `HKDF-SHA-512(salt = H(Hello || Accept), ikm = ss)` expanded with
   `"z2z:v1:hs:i2r"` and `"z2z:v1:hs:r2i"` into two 32-byte keys.
4. **R to I, Auth_R:** sealed under `hs:r2i` (nonce 0):
   `vk_r (2592) || sig_r`, where `sig_r = ML-DSA-87(sk_r, "z2z:v1:auth:r" || H(Hello || Accept))`.
   I decrypts, checks that `fingerprint(vk_r)` equals the node id it dialed, and verifies `sig_r`.
5. **I to R, Auth_I:** sealed under `hs:i2r` (nonce 0):
   `vk_i (2592) || sig_i`, with
   `sig_i = ML-DSA-87(sk_i, "z2z:v1:auth:i" || H(Hello || Accept || Auth_R))`. R verifies it; the
   initiator's node id is `fingerprint(vk_i)`.
6. Session keys: `HKDF-SHA-512(salt = H(all four messages), ikm = ss)` expanded with
   `"z2z:v1:data:i2r"` and `"z2z:v1:data:r2i"`.

Any failure (bad length, unknown suite, decryption, fingerprint mismatch, signature, timeout)
closes the connection without a reply. The whole handshake runs under `HANDSHAKE_TIMEOUT` on both
sides. The initiator speaks last, so it considers the handshake complete after sending Auth_I; if
R rejects Auth_I it closes the connection and I sees that as an error on its first record read.
Ephemeral keys, `ss` and handshake keys are zeroized once session keys exist. Each side learns the
peer's full verifying key, which the channel layer uses to check messages relayed by that peer.

## Records

After the handshake each direction is a sequence of records:

`len (u32 BE, ciphertext length) || ChaCha20-Poly1305(key, nonce = 0u32 || counter u64 BE, plaintext)`

with no associated data. The initiator sends under `data:i2r` and the responder under `data:r2i`.

- The counter starts at 0 and increases by one per record; a gap or a repeat fails decryption and
  closes the connection.
- Plaintext: `protocol (u16 BE) || flags (u8) || body`, at least 3 and at most `MAX_FRAME` bytes,
  so `len` is between 19 and `MAX_FRAME + 16`; anything else closes the connection. Flag bit 0 =
  more fragments follow; flag bit 1 = rekey; other bits must be zero. A message is the
  concatenation of consecutive fragments with the same protocol (a changed protocol closes the
  connection), an empty message is one record with an empty body, and a message is dropped (and
  the connection closed) if it would exceed `MAX_MESSAGE`.
- Rekey: a direction key may protect a data record only while fewer than `records - 1` records and
  fewer than `bytes` ciphertext bytes have used it (`REKEY_AFTER`). Otherwise the sender first
  sends a rekey record (protocol `0x0000`, flags exactly `0x02`, empty body) as the last record
  under the old key; then both sides replace the direction's key with
  `HKDF-SHA-512(salt = none, ikm = old key, info = "z2z:v1:rekey")` and reset the counter to 0. A
  sender may rekey earlier; a receiver closes the connection on a data record past the limit and
  on a malformed rekey record. Rekey records may sit between the fragments of a message.

Protocol numbers: `0x0000` control (rekey, keepalive, close), `0x0001` request/response,
`0x0002` channel messages, `0x0003` peer exchange, `0x0004` relay.

## Listener

An inbound TCP socket is counted against its remote IP (`HANDSHAKES_PER_IP` per window; the table
of tracked IPs is bounded and refuses new IPs while full of live windows) and then against
`MAX_PENDING_HANDSHAKES` (handshakes in progress plus finished connections not yet taken by the
application). A socket over either limit is closed at once without a reply.

## Connections

- A node keeps at most one connection per peer. When a second connection to the same peer is
  established (simultaneous dials), both sides keep the one initiated by the lower node id and
  close the other; otherwise the existing connection is kept and the new one closed.
- Inbound and outbound connections are capped separately (defaults 64 each); a connection over
  the cap is closed right after the handshake. Connections from a banned node id or IP are closed
  the same way.
- Control messages (protocol `0x0000`, besides rekey records) are one byte: `0x01` keepalive,
  `0x02` close. Anything else closes the connection. A side sends a keepalive after
  `KEEPALIVE` (20 s) without sending and closes the connection after 60 s without receiving a
  message. An unknown protocol number closes the connection.
- Each protocol has its own bounded receive queue per connection; a full queue stops reading,
  which pushes back on the peer through TCP.

## Request/response

`kind (1: 0 = request, 1 = response, 2 = error) || id (u64 BE) || app protocol (u16 BE) || body`.

- The sender of a request is always the handshake-authenticated peer; requests carry no sender
  field.
- A response or error carries the id and app protocol of its request; a known id with another
  protocol closes the connection, an unknown id (a late answer) is ignored.
- An error body is one byte: `0` declined (the application dropped the request), `1` busy (too
  many requests from this peer in flight), `2` rate limited, `3` overloaded (the node could not
  queue the request); receivers accept other codes as opaque.
- Each request has a timeout (default 30 s). Inbound requests in flight are capped per peer
  (default 32) and rate-limited per peer with a token bucket (default burst 64, 32 per second);
  excess requests get an error response. Outbound requests in flight are capped per peer.

## Channels

- A channel has a name and a mode (`1` = encrypted, `2` = public). Its id is
  `SHA3-256("z2z:v1:channel" || mode || name)`. z2z never encrypts channel content; in an
  encrypted channel the body is already ciphertext.
- Channel protocol (`0x0002`) messages are `kind (u8) || payload`:
  - `0` envelope (below);
  - `1` sender_key: one 2592-byte ML-DSA-87 verifying key;
  - `2` subscribe / `3` unsubscribe: one or more 32-byte channel ids (a malformed list, or a peer
    past the per-peer subscription cap, closes the connection).
  Each side announces all its subscriptions as the first channel message on a new connection and
  every change afterwards.
- Every message is a signed envelope with a fixed binary encoding (no CBOR):

  `suite (u8) || channel_id (32) || mode (u8) || sender (32-byte node id) || timestamp_ms (u64 BE)
  || body_len (u32 BE) || body || signature (4627)`

  where `signature = ML-DSA-87(sender key, "z2z:v1:channel-msg" || every byte before the
  signature)` (empty context). The suite must be `SUITE_V1` and the total length must be exactly
  `78 + body_len + 4627`. The message id is `SHA3-256("z2z:v1:msg-id" || every byte before the
  signature)`, so a re-signed copy is still a duplicate.
- Relays forward the original envelope bytes unchanged.
- The delivering peer sends the full verifying key of each sender other than itself once per
  connection (`sender_key`, just before the first envelope from that sender); the peer's own key is
  known from the handshake. Both sides keep the last 128 keys per connection in first-in,
  first-out order (a key already present keeps its slot), so the sender knows exactly which keys
  the receiver still has and resends evicted ones. A malformed key is a strike.
- Checks on receive, in order; any failure drops the message and, except for duplicates, adds a
  strike to the delivering peer (honest forwarding produces duplicates, so they carry no blame):
  1. Size, known (subscribed) channel, mode match, duplicate (by message id) and freshness
     (`|now - timestamp| <= 5 min`).
  2. Per-connection budget.
  3. Sender signature (with the handshake key or the per-connection key cache; an unknown sender
     fails). Only a verified message enters the duplicate cache.
  4. Per-sender budget.
  5. The caller's policy hook (`grid-net` runs the sector write policy here).
  6. Deliver, and forward to at most 6 subscribed peers other than the source and the sender.
- A node publishing its own message sends it to every connected subscribed peer and records it
  in its duplicate cache.
- Replay protection: the freshness window plus a duplicate cache that keeps entries for 10 min.
  The cache is bounded; when it is full of live entries new messages are dropped (failing
  closed).
- Strikes: 20 within 60 s disconnect the peer and ban its node id and IP for 10 min. The ban
  table is bounded; when full, expired bans go first, then the ban closest to expiry.

## Peers and relay

### Peer records

A peer record is `{ node_id, key, addrs, seq, signature }`, signed by the node's ML-DSA-87 key.
The record carries the full verifying key, so a record forwarded by a third party can be verified
without a connection to its subject. Encoding (integers big-endian):

```text
version   u8 = 1
node_id   [32]     must equal the node id (fingerprint) of key
key       [2592]   ML-DSA-87 verifying key (strict, canonical)
seq       u64      highest wins; nodes start at wall-clock ms and only increase
n_addrs   u8       0..=8
n_addrs × { len u16 (1..=512), address string }
signature [4627]   ML-DSA-87 (empty context) over "z2z/v1/peer-record" || every byte above
```

Each address string must be canonical (re-rendering the parsed address gives the same bytes), lead
to `node_id` (a direct address's node or a relayed address's target) and appear once. Records
are parsed strictly: a wrong version, length, count, a non-canonical or foreign address, trailing
bytes, a node id that is not the key's fingerprint or a bad signature rejects the record. A node's
own record lists its advertised direct addresses (configured, else the bound listen addresses)
plus one relayed address per live relay reservation; it is re-signed with a higher `seq` when a
reservation is gained or lost.

### Peer exchange (protocol `0x0003`)

- `0x01` request: exactly one byte.
- `0x02` records: `count u8 (1..=33)`, then `count × { len u16, record }`. The first record is the
  sender's own; its node id and key must equal the connection's authenticated peer. Up to 32
  known records follow (never the receiver's own, never the sender's again).

Each side sends a records message when a connection is set up and in answer to each request.
Inbound exchange messages are rate limited per connection (burst 4, 1/s; excess is dropped). An
invalid record or message closes the connection. Records about the receiving node are ignored.

### Peer store and dialing

- The store holds at most 1,024 records keyed by node id. A record replaces a stored one only
  with a higher `seq`; when full, the record inserted or updated longest ago is evicted.
- Dial backoff per node id: `1 s × 2^(failures−1)`, capped at 10 min; a connection resets it.
  Backoff state is bounded by the store capacity.
- Address filter for addresses learned from peers (ported from `grid-net`): unless private
  addresses are allowed, only globally routable hosts are dialed. Not routable: IPv4 loopback,
  private, link-local, unspecified and broadcast; IPv6 loopback, unspecified, unique-local
  (`fc00::/7`) and link-local (`fe80::/10`); the name `localhost`. Unspecified IPs are never
  dialed. A relayed address is judged by the relay's host. Addresses are deduplicated.
- The node keeps up to `target_peers` (default 8; 0 disables) connections: every
  `maintain_interval` (default 5 s) it dials, at most 8 at a time, bootstrap addresses first and
  then stored records that are not connected, not banned and not in backoff. There is no default
  bootstrap list.

### Relay (protocol `0x0004`)

Messages (kind byte first; circuit ids `u64`):

| kind   | name             | direction      | body                          |
|--------|------------------|----------------|-------------------------------|
| `0x01` | reserve          | client → relay | —                             |
| `0x02` | reserve-ok       | relay → client | TTL seconds `u32`             |
| `0x03` | reserve-err      | relay → client | code `u8`                     |
| `0x04` | connect          | client → relay | circuit, target node id `[32]`|
| `0x05` | incoming         | relay → client | circuit, source node id `[32]`|
| `0x06` | connect-ok       | relay → client | circuit                       |
| `0x07` | connect-err      | relay → client | circuit, code `u8`            |
| `0x08` | data-to-relay    | client → relay | circuit, 1..=16,000 bytes     |
| `0x09` | close-to-relay   | client → relay | circuit                       |
| `0x0a` | data-from-relay  | relay → client | circuit, 1..=16,000 bytes     |
| `0x0b` | close-from-relay | relay → client | circuit                       |

Codes: 1 not a relay, 2 limit reached, 3 target has no live reservation or is not connected,
4 bad request. Ids in `connect` are chosen by the client with the top bit clear; ids in
`incoming` are chosen by the relay with the top bit set. A malformed message closes the
connection; data for an unknown circuit is ignored.

- Reservation: a client sends `reserve` over a direct connection to the relay. The relay holds
  at most `max_reservations` (default 128) live reservations, each for a TTL (default 1 h;
  renewing is reserving again) and only while that connection is up. Its relayed address is
  `z2z://<client>@relay/<relay>@<relay host>:<port>`.
- Connect: the dialer sends `connect(circuit, target)`. If the target holds a live reservation
  on its current connection and the circuit limits allow (default 256 circuits, 16 per
  connection), the relay sends `incoming(circuit', source)` to the target and `connect-ok` to
  the dialer; else `connect-err`.
- The circuit is a byte stream. The dialer runs the z2z handshake as initiator (expecting
  `target`) and the target as responder, inside data messages; records follow the same way. The
  target drops the circuit unless the authenticated initiator equals the `source` the relay
  named. The relay sees and forwards only handshake messages and ciphertext records; any change
  makes the handshake or a record fail and the connection close.
- Caps: a circuit closes (close-from-relay on both legs) after 1 GiB forwarded (both directions
  summed) or 1 h, and when either leg's connection closes. Closing one end sends close-to-relay.
- Relayed connections are normal peers: they count against the connection limits, run every
  protocol, and report the relay's socket address. Bans of a relayed peer cover its node id
  only, not the relay's IP. Reservations and circuits are refused over relayed connections.
- The relay server is compiled only with the cargo feature `relay-server` and enabled per node
  in its configuration; other nodes answer `reserve` and `connect` with code 1. No relay address
  is built in.
- Each endpoint buffers at most 64 data chunks per circuit and runs at most 64 circuits and 16
  inbound relayed handshakes at once. A full circuit buffer pushes back on the whole connection
  to the relay (head-of-line blocking across circuits).

## Not built

QUIC, WebSocket, WebRTC, DHT, mDNS, AutoNAT, hole punching, UPnP, GossipSub meshes and scoring,
protocol negotiation and generic behaviour composition.
