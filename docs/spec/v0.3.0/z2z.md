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
| `REKEY_AFTER` | 2^20 records or 1 GiB per direction, whichever comes first |
| `KEEPALIVE` | 20 s idle; the connection closes after 60 s without traffic |

## Handshake

All handshake messages are length-prefixed (u32 big-endian) and at most 16 KiB. `I` is the
initiator (dialer), `R` the responder. `H` is SHA3-256 over the transcript so far: the exact bytes
of every handshake message, in order.

1. **I to R, Hello:** `suite (1) || nonce_i (32) || ek_i (1568)`, a fresh ephemeral ML-KEM-1024
   encapsulation key.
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
closes the connection without a reply. Ephemeral keys, `ss` and handshake keys are zeroized once
session keys exist. Each side learns the peer's full verifying key, which the channel layer uses
to check messages relayed by that peer.

## Records

After the handshake each direction is a sequence of records:

`len (u32 BE, ciphertext length) || ChaCha20-Poly1305(key, nonce = 0u32 || counter u64 BE, plaintext)`

- The counter starts at 0 and increases by one per record; a gap or a repeat fails decryption and
  closes the connection.
- Plaintext: `protocol (u16 BE) || flags (u8) || body`, at most `MAX_FRAME` bytes. Flag bit 0 =
  more fragments follow; a message is the concatenation of its fragments and is dropped (and the
  connection closed) if it would exceed `MAX_MESSAGE`.
- Rekey: after `REKEY_AFTER`, the sender sends a record with protocol `0x0000` and flag bit 1 set,
  then both sides replace the direction's key with `HKDF-SHA-512(salt = old key, info = "z2z:v1:rekey")`
  and reset the counter.

Protocol numbers: `0x0000` control (rekey, keepalive, close), `0x0001` request/response,
`0x0002` channel messages, `0x0003` peer exchange, `0x0004` relay.

## Request/response

`kind (1: 0 = request, 1 = response, 2 = error) || id (u64 BE) || app protocol (u16 BE) || body`.

- The sender of a request is always the handshake-authenticated peer; requests carry no sender
  field.
- Each request has a timeout (default 30 s). Inbound requests in flight are capped per peer
  (default 32) and rate-limited per peer; excess requests get an error response.

## Channels

- A channel has a name and a mode (`1` = encrypted, `2` = public). Its id is
  `SHA3-256("z2z:v1:channel" || mode || name)`. z2z never encrypts channel content; in an
  encrypted channel the body is already ciphertext.
- Every message is a signed envelope, canonical CBOR of:
  `{ suite, channel_id, mode, sender (32-byte node id), timestamp_ms, body, signature }`, where
  `signature = ML-DSA-87(sender key, "z2z:v1:channel-msg" || every other field)`.
- The delivering peer sends the full verifying key of each new sender once per connection
  (`sender_key` message); receivers keep it in a bounded cache keyed by node id.
- Checks on receive, in order; any failure drops the message and adds a strike to the delivering
  peer:
  1. Size, known channel, mode match, duplicate (by message hash) and freshness
     (`|now - timestamp| <= 5 min`).
  2. Per-connection budget.
  3. Sender signature (with the cached key; an unknown sender is dropped).
  4. Per-sender budget.
  5. The caller's policy hook (`grid-net` runs the sector write policy here).
  6. Deliver, and forward to at most 6 subscribed peers other than the source.
- Replay protection: the freshness window plus a duplicate cache that keeps entries for 10 min.
- Strikes: 20 within 60 s disconnect the peer and ban its node id and IP for 10 min.

## Peers and relay

- A peer record is `{ node_id, addrs, seq, signature }` signed by the node; peers exchange
  records on connect and on request; the store holds at most 1,024 records with dial backoff.
- Relay: a client reserves a slot on a relay over a normal z2z connection; peers dial it through
  the relay and run a full end-to-end z2z handshake inside the relayed stream, so the relay sees
  only ciphertext. Relayed circuits are capped at 1 hour and 1 GiB.

## Not built

QUIC, WebSocket, WebRTC, DHT, mDNS, AutoNAT, hole punching, UPnP, GossipSub meshes and scoring,
protocol negotiation and generic behaviour composition.
