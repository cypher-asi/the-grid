# Pre-pin Grid compatibility records

All key material here is public test data. `vault-identity.txt` uses the root, IDs, nonzero epoch and capabilities from zid's `tests/known_answers.rs`. Its expected identifiers are the **v2** fingerprints/DIDs, not the current v3 identifiers. `records/` contains the bytes emitted by Grid commit `183917d66a5b992ecbe3487db9994e04c9f68fa3` using the producer below. Its public keys matched the standalone revision’s known-answer vectors byte for byte.

The consumer test is `cargo test --locked -p grid-crypto --test pre_pin`. It needs no upstream checkout or `/tmp` paths.

## Independent producer

`producer/capture.rs` is a one-shot test for the **frozen** Grid source, not a generator to run against the consumer's workspace. The vault is private to the binary. In a disposable checkout of that Grid commit, include this file as `crates/zode-bin/src/vault/capture.rs` and add `#[cfg(test)] mod capture;` to that copy's `vault/mod.rs`. Keep the snapshot's Cargo.lock and local zid dependency. From the copy, run:

```sh
RUST_MIN_STACK=16777216 ZID_VECTOR_DIR=/path/to/pinned-zid/tests/vectors \
  GRID_CAPTURE_DIR=/absolute/path/to/new-capture-dir \
  cargo test --locked -p zode-bin --bin zode-bin vault::capture::capture_frozen_grid -- --exact
```

The parent of the output directory must exist; the directory itself must not. The test compares the derived identity and machine public keys byte-for-byte against the legacy upstream vectors. It seals and opens a format-3 vault (password `public-grid-fixture`), encodes a ZID claim, signs its public append, and wraps and unwraps a 32-byte `42`-hex sector key. The envelope's program and owner sector are recorded as raw bytes. Sender and recipient use the same synthetic root, IDs and capabilities; recipient epoch is the recorded vault epoch, sender epoch is one greater. `.bin`, `.zvlt` and `.cbor` outputs contain raw bytes, not hex or paths into either source tree.

A successful capture should be preserved and replayed; salts, nonces, KEM ciphertexts and hedged signatures are randomized. Do not compare two independent writes for equality or regenerate an old record to resolve a failing reader test.
