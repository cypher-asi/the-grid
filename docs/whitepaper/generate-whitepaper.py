"""Generate an arXiv-style two-column whitepaper PDF from the Grid Protocol spec.

Uses Edge headless via Chrome DevTools Protocol for proper running footer support.
"""

import base64
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

VERSION = "0.6.0"

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

HTML_CONTENT = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>THE GRID</title>
<style>
@page {
    size: letter;
    margin: 1.8cm 2.2cm 2.8cm 2.2cm;
}

* { box-sizing: border-box; margin: 0; padding: 0; }

body {
    font-family: 'Times New Roman', Times, serif;
    font-size: 9pt;
    line-height: 1.4;
    color: #000;
    text-rendering: optimizeLegibility;
    -webkit-font-smoothing: antialiased;
}

/* ── Title block (full-width, above columns) ── */
.title-block {
    text-align: center;
    padding-top: 10em;
    padding-bottom: 4em;
    margin-bottom: 0.4em;
}

.title-block h1 {
    font-size: 14pt;
    font-weight: 700;
    margin: 0 0 0.8em 0;
    letter-spacing: -0.01em;
    line-height: 1.18;
}

.authors {
    font-size: 10pt;
    margin-bottom: 0em;
}

.affiliation {
    font-size: 8.5pt;
    font-style: normal;
    color: #000;
    margin-bottom: 0.6em;
}

/* ── Two-column body ── */
.two-col {
    column-count: 2;
    column-gap: 1.8em;
    column-rule: none;
    column-fill: auto;
}

/* ── Headings ── */
h2 {
    font-size: 10.5pt;
    font-weight: 700;
    margin: 1em 0 0.35em 0;
    padding-top: 0.3em;
    border-top: 0.6pt solid #bbb;
    break-after: avoid;
}

h2:first-of-type {
    border-top: none;
    padding-top: 0;
}

h3 {
    font-size: 9pt;
    font-weight: 700;
    margin: 0.75em 0 0.25em 0;
    page-break-after: avoid;
}

h4 {
    font-size: 8.5pt;
    font-weight: 700;
    font-style: italic;
    margin: 0.55em 0 0.15em 0;
    page-break-after: avoid;
}

/* ── Paragraphs ── */
p {
    margin: 0 0 0.5em 0;
    text-align: justify;
    hyphens: auto;
    orphans: 2;
    widows: 2;
}

/* ── Tables ── */
table {
    width: 100%;
    border-collapse: collapse;
    font-size: 7pt;
    margin: 0.45em 0 0.55em 0;
    break-inside: avoid;
    line-height: 1.3;
}

th, td {
    border-top: 0.4pt solid #aaa;
    border-bottom: 0.4pt solid #aaa;
    padding: 2pt 3pt;
    text-align: left;
    vertical-align: top;
}

th {
    font-weight: 700;
    border-bottom: 0.8pt solid #444;
    background: #f4f4f4;
    font-size: 7pt;
}

tr:last-child td {
    border-bottom: 0.8pt solid #444;
}

/* ── Code blocks ── */
pre {
    font-family: 'Times New Roman', Times, serif;
    font-size: 7pt;
    line-height: 1.32;
    background: #f5f5f5;
    border: 0.4pt solid #ddd;
    border-radius: 1.5pt;
    padding: 3pt 5pt;
    margin: 0.4em 0 0.5em 0;
    overflow-wrap: break-word;
    white-space: pre-wrap;
    break-inside: avoid;
}

code {
    font-family: 'Times New Roman', Times, serif;
    font-size: 7.5pt;
    background: #eee;
    padding: 0.3pt 1.5pt;
    border-radius: 1pt;
}

pre code {
    background: none;
    padding: 0;
    font-size: 7pt;
}

/* ── Lists ── */
ul, ol {
    margin: 0.25em 0 0.45em 0;
    padding-left: 1.4em;
}

li {
    margin-bottom: 0.12em;
}

/* ── Horizontal rule ── */
hr {
    border: none;
    border-top: 0.4pt solid #ccc;
    margin: 0.8em 0;
}

strong { font-weight: 700; }
em { font-style: italic; }

sup { font-size: 65%; vertical-align: super; }
</style>
</head>
<body>

<div class="title-block">
    <h1>THE GRID</h1>
    <div class="affiliation">The Global Resilient Internet Datalink</div>
    <div class="authors">n3o</div>
</div>

<div class="two-col">

<h2 style="border-top: none; padding-top: 0; margin-top: 0;">Abstract</h2>

<p>
Global consensus is required only when multiple actors mutate shared, non-commutative state.
Traditional blockchains impose global ordering across all state transitions, forcing unrelated
computation to synchronize and replicate unnecessarily. This architecture introduces systemic
coordination bottlenecks, state bloat, and artificial throughput ceilings driven by network-wide
agreement rather than actual conflict density.
</p>

<p>
THE GRID is a distributed verifiable execution environment that separates execution from
coordination. ZODES form a peer-to-peer mesh where Programs and Services manage IO,
zero-knowledge Proofs attest to valid state transitions, and storage Sectors persist ordered,
encrypted state commitments. State is modeled as immutable objects or notes that are consumed
and recreated, eliminating shared mutable balances and reducing contention to the specific
assets involved in a transaction.
</p>

<p>
A globally staked validator set is randomly assigned to conflict domains. Consensus is invoked
only when transactions attempt to consume the same object or nullifier. Domain committees issue
quorum-signed certificates that finalize state transitions, preventing double-spends without
requiring network-wide ordering. Independent state evolves in parallel across Sectors, reducing
coordination complexity from global agreement to domain-scoped validation.
</p>

<p>
Higher-level Services compose over Proof-verified, certificate-finalized state, enabling
scalable verifiable computation without inheriting blockchain-wide replication or fee-market
constraints.
</p>

<h2>1 &ensp;Introduction</h2>

<p>The Grid is a peer-to-peer encrypted storage protocol. Participating nodes&mdash;called <strong>ZODES</strong>&mdash;form a network of program-scoped, append-only log stores. Clients encrypt all data locally before upload; ZODES store and serve only opaque ciphertext. The protocol has no consensus layer, no tokens, and no global state.</p>

<p>Existing decentralized storage systems typically require participants to reach consensus on a shared ledger, introduce protocol-native tokens to incentivize storage providers, or maintain globally replicated state that every node must process. These design choices impose coordination overhead, economic complexity, and scalability ceilings that are unnecessary when the primary goal is simply to store and retrieve encrypted blobs. The Grid sidesteps these concerns entirely: a ZODE is a stateless relay that accepts ciphertext, appends it to a local log, and optionally gossips it to peers. There is no ordering protocol beyond append indexing, no fee market, and no finality mechanism. The result is a minimal, high-throughput substrate on which higher-level applications&mdash;identity registries, messaging channels, document stores&mdash;can be composed as <em>programs</em> without inheriting the weight of a full blockchain stack. A Services layer built atop this substrate provides a standard framework for stateless servers that use programs for persistent state and expose HTTP endpoints, supporting both native and sandboxed WASM runtimes.</p>

<p>Cryptographic privacy is a first-class invariant rather than an optional feature. Every entry is encrypted client-side with either XChaCha20-Poly1305 or a ZK-friendly Poseidon sponge, and signatures are embedded inside the ciphertext so that ZODES can never observe authorship, content structure, or access patterns beyond coarse timing and payload size. Post-quantum resistance is likewise non-negotiable: all signing and key-agreement operations use hybrid constructions that pair classical algorithms (Ed25519, X25519) with their post-quantum counterparts (ML-DSA-65, ML-KEM-768), ensuring that an attacker must break both families simultaneously. This document defines the Grid protocol in implementation-neutral terms. Any conforming implementation&mdash;regardless of programming language&mdash;that follows the wire formats, cryptographic constructions, and behavioral rules described here can interoperate with any other conforming implementation.</p>

<h2>2 &ensp;Terminology</h2>

<table>
<tr><th>Term</th><th>Definition</th></tr>
<tr><td><strong>NeuralKey</strong></td><td>A 256-bit root secret from which all identity and machine keys are deterministically derived.</td></tr>
<tr><td><strong>ZODE</strong></td><td>A storage node that participates in the Grid network. Identified by a libp2p PeerId, displayed with a <code>Zx</code> prefix. The prefix is display-only; wire and storage formats use the raw PeerId.</td></tr>
<tr><td><strong>Client</strong></td><td>Any participant that connects to ZODES to store or retrieve data. A client does not serve requests.</td></tr>
<tr><td><strong>Program</strong></td><td>A named, versioned application scope. All storage, subscriptions, and topic routing are scoped by program.</td></tr>
<tr><td><strong>ProgramId</strong></td><td>A 32-byte identifier derived as <code>SHA-256(CBOR(ProgramDescriptor))</code>.</td></tr>
<tr><td><strong>Sector</strong></td><td>An append-only log of encrypted entries identified by a <code>(ProgramId, SectorId)</code> pair.</td></tr>
<tr><td><strong>SectorId</strong></td><td>An opaque 32-byte identifier. In the sector protocol, sector IDs MUST be exactly 32&nbsp;bytes.</td></tr>
<tr><td><strong>Entry</strong></td><td>A single encrypted blob appended to a sector log. Entries are indexed 0, 1, 2, &hellip;</td></tr>
<tr><td><strong>SectorKey</strong></td><td>A random 256-bit symmetric key used to encrypt sector entries (&sect;7).</td></tr>
<tr><td><strong>Topic</strong></td><td>A GossipSub topic string of the form <code>prog/&lt;program_id_hex&gt;</code> (programs) or <code>svc/&lt;service_id_hex&gt;</code> (services).</td></tr>
<tr><td><strong>Service</strong></td><td>An active, stateless process that runs on a ZODE, uses Programs for persistent state, and exposes HTTP endpoints. Contrast with Programs, which are passive descriptors.</td></tr>
<tr><td><strong>ServiceId</strong></td><td>A 32-byte identifier derived as <code>SHA-256(CBOR(ServiceDescriptor))</code>.</td></tr>
<tr><td><strong>ServiceDescriptor</strong></td><td>A CBOR map declaring a service&rsquo;s name, version, required programs, and owned programs.</td></tr>
<tr><td><strong>ProgramStore</strong></td><td>A key-value abstraction over sector append-logs provided to services. Keys map to SectorIds via <code>SHA-256(key)</code>; values are sector log entries.</td></tr>
</table>

<h2>3 &ensp;Serialization</h2>

<p>All protocol messages, program descriptors, and gossip payloads use <strong>CBOR</strong> (RFC&nbsp;8949) with deterministic encoding (RFC&nbsp;8949 &sect;4.2.1).</p>

<p>Implementations MUST produce identical byte sequences for identical logical values. Field ordering within CBOR maps MUST be consistent. The canonical CBOR bytes are the input to all hash operations (ProgramId derivation, CID computation, etc.). Binary fields (payloads, keys, ciphertexts) are encoded as CBOR byte strings.</p>

<h2>4 &ensp;Cryptographic Identity</h2>

<h3>4.1 &ensp;Key Hierarchy</h3>

<p>All keys derive from a <strong>NeuralKey</strong>&mdash;a 256-bit secret generated by CSPRNG.</p>

<pre><code>NeuralKey (256-bit CSPRNG)
|
+-- IdentitySigningKey (Ed25519 + ML-DSA-65)
|   Derived with: identity_id (16 bytes)
|
+-- MachineKeyPair (per device, per epoch)
    Derived with: identity_id, machine_id, epoch
    Contains:
    +-- Ed25519      (classical signing)
    +-- X25519       (classical key agreement)
    +-- ML-DSA-65    (post-quantum signing)
    +-- ML-KEM-768   (post-quantum encapsulation)</code></pre>

<p>All four key types are always present in every MachineKeyPair. There is no classical-only mode.</p>

<h3>4.2 &ensp;Key Derivation</h3>

<p>All derivation uses <strong>HKDF-SHA256</strong> with <code>salt = None</code> unless otherwise specified.</p>

<h4>Identity Signing Key</h4>

<p>Two separate derivations from the NeuralKey:</p>

<table>
<tr><th>Component</th><th>HKDF info</th></tr>
<tr><td>Ed25519 seed</td><td><code>"cypher:id:identity:v1" || identity_id</code></td></tr>
<tr><td>ML-DSA-65 seed</td><td><code>"cypher:id:identity:pq-sign:v1" || identity_id</code></td></tr>
</table>

<h4>Machine Key Pair</h4>

<p>Two-level derivation. <strong>Step 1</strong>&mdash;Machine seed:</p>

<pre><code>machine_seed = HKDF-SHA256(
    ikm  = NeuralKey,
    info = "cypher:shared:machine:v1"
           || identity_id || machine_id
           || epoch_be_bytes
)</code></pre>

<p><strong>Step 2</strong>&mdash;Individual key seeds from machine seed:</p>

<table>
<tr><th>Component</th><th>HKDF info</th></tr>
<tr><td>Ed25519 signing</td><td><code>"cypher:shared:machine:sign:v1" || machine_id</code></td></tr>
<tr><td>X25519 encryption</td><td><code>"cypher:shared:machine:encrypt:v1" || machine_id</code></td></tr>
<tr><td>ML-DSA-65 signing</td><td><code>"cypher:shared:machine:pq-sign:v1" || machine_id</code></td></tr>
<tr><td>ML-KEM-768 encap</td><td><code>"cypher:shared:machine:pq-encrypt:v1" || machine_id</code></td></tr>
</table>

<p>ML-KEM-768 keys are generated deterministically: the PQ encrypt seed is expanded via HKDF into <code>d</code> (<code>"mlkem768:d"</code>) and <code>z</code> (<code>"mlkem768:z"</code>) parameters, which are passed to ML-KEM-768 deterministic key generation.</p>

<h3>4.3 &ensp;Machine Key Capabilities</h3>

<p>Machine keys carry a bitflag:</p>

<table>
<tr><th>Bit</th><th>Name</th><th>Value</th></tr>
<tr><td>0</td><td>SIGN</td><td>0x01</td></tr>
<tr><td>1</td><td>ENCRYPT</td><td>0x02</td></tr>
<tr><td>2</td><td>STORE</td><td>0x04</td></tr>
<tr><td>3</td><td>FETCH</td><td>0x08</td></tr>
</table>

<p>Capabilities are metadata; enforcement is at the application/policy layer.</p>

<h3>4.4 &ensp;Hybrid Signatures</h3>

<p>A <strong>HybridSignature</strong> always contains both components:</p>

<table>
<tr><th>Component</th><th>Size</th><th>Description</th></tr>
<tr><td>Ed25519</td><td>64 bytes</td><td>Classical signature</td></tr>
<tr><td>ML-DSA-65</td><td>3,309 bytes</td><td>Post-quantum signature</td></tr>
</table>

<p><strong>Binary format:</strong> <code>ed25519_bytes (64) || ml_dsa_bytes (3309)</code></p>

<p>Both components sign the same message. <strong>Both MUST verify</strong> for the signature to be considered valid.</p>

<h3>4.5 &ensp;Hybrid Key Encapsulation</h3>

<p>Key agreement combines X25519 and ML-KEM-768:</p>

<pre><code>x25519_ss = X25519(sender_secret,
                   recipient_public)
(mlkem_ct, mlkem_ss) =
    ML-KEM-768.Encapsulate(recipient_pk)

shared_secret = HKDF-SHA256(
    ikm  = x25519_ss || mlkem_ss,
    salt = None,
    info = "zid:encap:v1"
) -> 32 bytes</code></pre>

<p>The output is a <code>SharedSecret</code> (32&nbsp;bytes) and an <code>EncapBundle</code>:</p>

<table>
<tr><th>Field</th><th>Size</th><th>Description</th></tr>
<tr><td><code>x25519_public</code></td><td>32 bytes</td><td>Sender's static X25519 public key</td></tr>
<tr><td><code>mlkem_ciphertext</code></td><td>1,088 bytes</td><td>ML-KEM-768 ciphertext</td></tr>
</table>

<p>An attacker must break <strong>both</strong> X25519 and ML-KEM-768 to recover the shared secret.</p>

<h3>4.6 &ensp;DID Encoding</h3>

<p>Ed25519 public keys are encoded as <code>did:key</code> identifiers: <code>did:key:z</code> + <code>base58btc(0xed01 || ed25519_public_key_bytes)</code>. The multicodec prefix <code>0xed01</code> identifies Ed25519 public keys.</p>

<h3>4.7 &ensp;Shamir Secret Sharing</h3>

<p>The NeuralKey MAY be split into Shamir shares for backup and recovery. <strong>Split</strong>: <code>split(secret[32], total, threshold, rng)</code>. <strong>Combine</strong>: <code>combine(shares[&ge; threshold])</code>. Each share is serialized as hex: <code>hex(index_byte || share_data)</code>.</p>

<p>Identity generation, signing, and machine key derivation can all operate by <strong>ephemerally reconstructing</strong> the NeuralKey from shares, performing the operation, and immediately zeroizing the secret.</p>

<h2>5 &ensp;Programs</h2>

<p>A <strong>Program</strong> is the fundamental organizational unit of the Grid. It defines a named, versioned data scope: all storage, subscriptions, topic routing, and encryption policy are scoped by program. Programs are passive descriptors&mdash;they specify <em>what</em> data looks like, not how to process it.</p>

<h3>5.1 &ensp;ProgramDescriptor</h3>

<p>A CBOR map with at minimum:</p>

<table>
<tr><th>Field</th><th>Type</th><th>Description</th></tr>
<tr><td><code>name</code></td><td>text string</td><td>Short program name</td></tr>
<tr><td><code>version</code></td><td>unsigned integer (u32)</td><td>Program version number</td></tr>
<tr><td><code>proof_required</code></td><td>boolean</td><td>Whether Valid-Sector proofs are required</td></tr>
<tr><td><code>proof_system</code></td><td>optional ProofSystem</td><td><code>None</code> &rarr; XChaCha20-Poly1305; <code>Groth16</code> &rarr; Poseidon sponge + shape proofs (&sect;7, &sect;8)</td></tr>
</table>

<p>Program-specific descriptors MAY add additional fields. Two implementations that serialize the same descriptor fields to CBOR MUST produce the same ProgramId.</p>

<h3>5.2 &ensp;ProgramId</h3>

<p>A 32-byte value:</p>
<pre><code>ProgramId = SHA-256(CBOR(ProgramDescriptor))</code></pre>
<p>Displayed as 64 lowercase hex characters.</p>

<h3>5.3 &ensp;ZID (Zero Identity)</h3>

<table>
<tr><th>Field</th><th>Value</th></tr>
<tr><td><code>name</code></td><td><code>"zid"</code></td></tr>
<tr><td><code>version</code></td><td><code>1</code></td></tr>
<tr><td><code>proof_required</code></td><td><code>false</code></td></tr>
</table>

<p><strong>ZidMessage:</strong> <code>owner_did</code> (text), <code>display_name</code> (optional text), <code>timestamp_ms</code> (uint64), <code>signature</code> (PQ-hybrid, &sect;7.7).</p>

<h3>5.4 &ensp;Interlink</h3>

<p><strong>v2 Descriptor (current default):</strong></p>

<table>
<tr><th>Field</th><th>Value</th></tr>
<tr><td><code>name</code></td><td><code>"interlink"</code></td></tr>
<tr><td><code>version</code></td><td><code>2</code></td></tr>
<tr><td><code>proof_required</code></td><td><code>true</code></td></tr>
<tr><td><code>proof_system</code></td><td><code>Groth16</code></td></tr>
</table>

<p><strong>ZMessage:</strong> <code>sender_did</code>, <code>channel_id</code>, <code>content</code> (UTF-8), <code>timestamp_ms</code>, <code>signature</code>. Maximum encoded message size: 64&nbsp;KB.</p>

<p><strong>Channel-to-sector mapping:</strong></p>
<pre><code>SectorId = SHA-256("interlink/channel/"
                   || channel_id_bytes)</code></pre>

<p>ZID (v1) and Interlink (v2) are <strong>default programs</strong>: ZODES subscribe to them automatically.</p>

<h2>6 &ensp;Sectors &amp; Storage</h2>

<p>Within a program, data is organized into <strong>sectors</strong>&mdash;append-only logs of encrypted entries. A sector is identified by a <code>(ProgramId, SectorId)</code> pair.</p>

<h3>6.1 &ensp;SectorId</h3>

<p>An opaque 32-byte identifier. In the sector protocol, sector IDs MUST be exactly 32 bytes. ZODES MUST reject requests with non-32-byte sector IDs. Displayed as lowercase hex.</p>

<h3>6.2 &ensp;Cid (Content Identifier)</h3>

<pre><code>Cid = SHA-256(ciphertext)</code></pre>

<p>A 32-byte content-addressed identifier derived from the stored ciphertext. Displayed as 64 lowercase hex characters.</p>

<h3>6.3 &ensp;Append-Only Logs</h3>

<p>Each sector is an ordered sequence of entries indexed starting at&nbsp;0.</p>

<h3>6.4 &ensp;Key Layout</h3>

<pre><code>key = program_id (32 B) || sector_id (32 B)
   || index (8 B, big-endian)</code></pre>

<p>Total key size: 72 bytes.</p>

<h3>6.5 &ensp;Operations</h3>

<table>
<tr><th>Operation</th><th>Behavior</th></tr>
<tr><td><strong>append</strong></td><td>Reverse-seek to find max index, write at <code>max + 1</code></td></tr>
<tr><td><strong>insert_at</strong></td><td>Write at specific index if unoccupied (idempotent)</td></tr>
<tr><td><strong>read_log</strong></td><td>Forward-iterate from <code>from_index</code>, return up to <code>max_entries</code></td></tr>
<tr><td><strong>log_length</strong></td><td>Reverse-seek to find max index + 1 (0 if empty)</td></tr>
</table>

<h3>6.6 &ensp;Policy Enforcement</h3>

<table>
<tr><th>Policy</th><th>Description</th></tr>
<tr><td>Program allowlist</td><td>Only serve programs in effective topic set. Reject: <code>PolicyReject</code>.</td></tr>
<tr><td>Sector filter</td><td>Optionally restrict to explicit sector ID set.</td></tr>
<tr><td>Entry size limit</td><td>Max 256 KB per entry. Reject: <code>InvalidPayload</code>.</td></tr>
<tr><td>Batch limits</td><td>Max 64 entries, 4 MB total. Reject: <code>BatchTooLarge</code>.</td></tr>
<tr><td>Shape proof</td><td>Verify <code>ShapeProof</code> when <code>proof_system = Groth16</code>. Reject: <code>ProofInvalid</code>.</td></tr>
<tr><td>Per-program quota</td><td>Optional max bytes per program.</td></tr>
</table>

<h2>7 &ensp;Encryption &amp; Signing</h2>

<p>Data in sectors is protected by two complementary mechanisms: encryption ensures confidentiality; signing provides authenticity and integrity. Both happen client-side&mdash;ZODES never see plaintext.</p>

<h3>7.1 &ensp;SectorKey</h3>

<p>A SectorKey is a random 256-bit symmetric key generated via CSPRNG. Key wrapping (&sect;7.5) is unchanged regardless of encryption algorithm.</p>

<h3>7.2 &ensp;XChaCha20-Poly1305</h3>

<pre><code>sealed = nonce (24 bytes) || ciphertext || tag (16 bytes)</code></pre>

<p><strong>Nonce:</strong> 192-bit, randomly generated per encryption. <strong>AAD:</strong> <code>program_id (32) || sector_id (32)</code>, binding ciphertext to its program and sector.</p>

<h3>7.3 &ensp;Poseidon Sponge</h3>

<p><strong>Parameters:</strong> BN254 scalar field, rate=2, capacity=1.</p>

<pre><code>sealed = nonce (32 bytes)
      || ciphertext_elements (32 bytes each)
      || tag (32 bytes)</code></pre>

<ul>
<li><strong>Nonce:</strong> 256-bit, randomly generated per encryption.</li>
<li><strong>AAD:</strong> <code>program_id || sector_id</code> absorbed into the sponge before the plaintext.</li>
<li><strong>Field element packing:</strong> Plaintext is split into chunks of 30 data bytes. Each chunk is packed into a 32-byte field element as <code>[1-byte length][up to 30 bytes data][zero-pad]</code>.</li>
<li><strong>Duplex mode:</strong> The sponge absorbs key, nonce, and AAD elements. For each rate-sized chunk it squeezes keystream, adds to plaintext to produce ciphertext, then absorbs plaintext.</li>
<li><strong>Tag:</strong> Final 32-byte squeeze authenticates the entire encryption.</li>
</ul>

<p>The choice of algorithm is per-program via <code>proof_system</code> in the ProgramDescriptor (&sect;5.1): <code>None</code> uses XChaCha20-Poly1305; <code>Groth16</code> uses Poseidon sponge (required for shape proofs, &sect;8).</p>

<h3>7.4 &ensp;Padding</h3>

<p>Before encryption, content MUST be padded to fixed-size buckets to resist payload-size analysis. Buckets grow in 2&times; progression:</p>

<table>
<tr><th>Content size (incl. 4-byte prefix)</th><th>Padded to</th></tr>
<tr><td>0 &ndash; 256 B</td><td>256 B</td></tr>
<tr><td>257 &ndash; 512 B</td><td>512 B</td></tr>
<tr><td>513 &ndash; 1,024 B</td><td>1 KB</td></tr>
<tr><td>1,025 &ndash; 2,048 B</td><td>2 KB</td></tr>
<tr><td>2,049 &ndash; 4,096 B</td><td>4 KB</td></tr>
<tr><td>4,097 &ndash; 8,192 B</td><td>8 KB</td></tr>
<tr><td>8,193 &ndash; 16,384 B</td><td>16 KB</td></tr>
<tr><td>16,385 &ndash; 32,768 B</td><td>32 KB</td></tr>
<tr><td>32,769 &ndash; 65,536 B</td><td>64 KB</td></tr>
<tr><td>65,537 &ndash; 131,072 B</td><td>128 KB</td></tr>
<tr><td>131,073 &ndash; 262,144 B</td><td>256 KB</td></tr>
<tr><td>&gt; 262,144 B</td><td>Next 256 KB multiple</td></tr>
</table>

<p><strong>Padding format:</strong></p>

<pre><code>padded = content_length (4 bytes, LE)
      || content
      || 0x00 * (bucket_size - 4 - content_length)</code></pre>

<h3>7.5 &ensp;Key Wrapping</h3>

<p><strong>Step 1&mdash;Hybrid key agreement:</strong> between sender's MachineKeyPair and the recipient's MachinePublicKey using &sect;4.5, producing a <code>SharedSecret</code> and <code>EncapBundle</code>.</p>

<p><strong>Step 2&mdash;Context-bound wrapping:</strong></p>

<pre><code>wrap_key = HKDF-SHA256(
    ikm  = SharedSecret,
    salt = None,
    info = "grid:sector-key-wrap:v1"
           || program_id || sector_id
)

wrapped_sector_key = XChaCha20-Poly1305(
    key       = wrap_key,
    nonce     = random 192-bit,
    plaintext = sector_key_bytes
)</code></pre>

<p>The result is a <strong>KeyEnvelopeEntry</strong>:</p>

<table>
<tr><th>Field</th><th>Type</th><th>Description</th></tr>
<tr><td><code>recipient_did</code></td><td>text</td><td><code>did:key</code> of recipient</td></tr>
<tr><td><code>sender_x25519_public</code></td><td>bytes</td><td>Sender's X25519 public key (32&nbsp;B)</td></tr>
<tr><td><code>mlkem_ciphertext</code></td><td>bytes</td><td>ML-KEM-768 ciphertext (1,088&nbsp;B)</td></tr>
<tr><td><code>wrapped_key</code></td><td>bytes</td><td><code>nonce(24) || enc_key(32) || tag(16)</code> = 72&nbsp;B</td></tr>
</table>

<h3>7.6 &ensp;Sector ID Derivation</h3>

<p>For metadata-private storage, sector IDs are derived client-side via two-step HKDF:</p>

<pre><code>derivation_key = HKDF-SHA256(
    ikm=shared_secret,
    salt="grid:sector:v1",
    info="grid:sector:derive-key:v1")

sector_id = HKDF-SHA256(
    ikm=derivation_key,
    salt="grid:sector:v1",
    info=&lt;application-defined string&gt;)</code></pre>

<p>The intermediate derivation key MUST be zeroized after use. Info string convention: <code>"grid:{program}:{purpose}:{...fields}"</code>.</p>

<p><strong>Properties:</strong> Deterministic (same secret + info &rarr; same sector ID), Unlinkable (different info strings &rarr; unrelated IDs), Collision-resistant (32-byte HKDF output).</p>

<h3>7.7 &ensp;Message Signing</h3>

<p>Signatures provide authenticity and integrity for entries within the encrypted blob. They are PQ-hybrid (Ed25519 + ML-DSA-65) and are produced before encryption, verified after decryption. Signatures live <strong>inside</strong> the encrypted payload&mdash;the ZODE never sees them.</p>

<h3>7.8 &ensp;Signable Bytes</h3>

<pre><code>signable_bytes = canonical_cbor(
    all_fields_except_signature)</code></pre>

<p>Fields MUST be serialized in deterministic CBOR order.</p>

<h3>7.9 &ensp;HybridSignature Format</h3>

<p><code>Ed25519 (64) || ML-DSA-65 (3309)</code> = 3,373 bytes total. Both components sign the same <code>signable_bytes</code>. <strong>Both MUST verify.</strong></p>

<h3>7.10 &ensp;Signing and Verification Flow</h3>

<ol>
<li><strong>Signing:</strong> Client computes <code>signable_bytes</code>, signs with both algorithms, appends signature, then encrypts.</li>
<li><strong>Verification:</strong> Recipient decrypts, recomputes <code>signable_bytes</code>, verifies both Ed25519 and ML-DSA-65.</li>
</ol>

<h3>7.11 &ensp;Ed25519-Only Fallback (v1)</h3>

<p>For v1 compatibility, programs MAY support Ed25519-only signatures (64 bytes).</p>

<h2>8 &ensp;Shape Proofs</h2>

<p>Shape proofs allow clients to prove that an encrypted blob conforms to a declared schema without revealing plaintext. Programs with <code>proof_system = Groth16</code> use Poseidon sponge encryption (&sect;7.3) and MAY attach a shape proof to each entry.</p>

<h3>8.1 &ensp;ProofSystem Enum</h3>

<table>
<tr><th>Variant</th><th>Encryption</th><th>Shape proofs</th></tr>
<tr><td><code>None</code></td><td>XChaCha20-Poly1305</td><td>Not supported</td></tr>
<tr><td><code>Groth16</code></td><td>Poseidon sponge</td><td>Supported</td></tr>
</table>

<h3>8.2 &ensp;FieldSchema</h3>

<p>Message structure is described by a <strong>FieldSchema</strong>: a sequence of <code>FieldDef</code> (named field + <code>CborType</code>).</p>

<pre><code>schema_hash = SHA-256(canonical_cbor(schema))</code></pre>

<h3>8.3 &ensp;ShapeProof Wire Format</h3>

<table>
<tr><th>Field</th><th>Type</th><th>Description</th></tr>
<tr><td><code>proof_system</code></td><td>ProofSystem</td><td><code>Groth16</code></td></tr>
<tr><td><code>ciphertext_hash</code></td><td>bytes(32)</td><td>Poseidon(C)</td></tr>
<tr><td><code>proof_bytes</code></td><td>byte string</td><td>Groth16 proof</td></tr>
<tr><td><code>schema_hash</code></td><td>bytes(32)</td><td>SHA-256 of schema</td></tr>
<tr><td><code>size_bucket</code></td><td>uint32</td><td>Circuit bucket size</td></tr>
</table>

<h3>8.4 &ensp;Universal Circuit</h3>

<p>The shape-proof circuit proves three predicates:</p>

<ol>
<li><strong>shape(B)</strong>&mdash;Plaintext B conforms to the FieldSchema.</li>
<li><strong>Poseidon_encrypt(B, K, N, AAD) = C</strong>&mdash;Ciphertext C is the correct encryption.</li>
<li><strong>Poseidon(C) = ciphertext_hash</strong>&mdash;Public hash matches.</li>
</ol>

<h3>8.5 &ensp;Strong Binding</h3>

<p>The ZODE computes <code>Poseidon(received_ciphertext)</code> and MUST verify it equals the attested <code>ciphertext_hash</code>.</p>

<h3>8.6 &ensp;Message-Size Buckets</h3>

<table>
<tr><th>Bucket</th><th>Max size</th></tr>
<tr><td>1 KB</td><td>1,024 bytes</td></tr>
<tr><td>4 KB</td><td>4,096 bytes</td></tr>
<tr><td>16 KB</td><td>16,384 bytes</td></tr>
<tr><td>64 KB</td><td>65,536 bytes</td></tr>
</table>

<p><strong>Version 1:</strong> Only 1 KB and 4 KB buckets are supported. One (pk, vk) pair per bucket; setup is program-agnostic.</p>

<h3>8.7 &ensp;Verification Rules</h3>

<ol>
<li>Groth16 proof verifies against vk for the declared <code>size_bucket</code>.</li>
<li><code>Poseidon(received_ciphertext) == ciphertext_hash</code>.</li>
<li><code>schema_hash</code> matches the program's declared schema.</li>
<li>Entry size (post-padding) fits within <code>size_bucket</code>.</li>
</ol>

<h2>9 &ensp;Networking</h2>

<h3>9.1 &ensp;ZODE ID</h3>

<p>A libp2p PeerId. On the wire and in storage, the raw PeerId bytes are used. For human display, the canonical format is <code>Zx&lt;PeerId_string&gt;</code>. The <code>Zx</code> prefix MUST NOT appear in wire formats.</p>

<h3>9.2 &ensp;Topic Naming</h3>

<p>Programs use topics of the form <code>prog/&lt;program_id_hex&gt;</code> where <code>program_id_hex</code> is the 64-char lowercase hex encoding of the 32-byte ProgramId. ZODES subscribe to one or more topics and only accept requests for subscribed programs. Services use topics of the form <code>svc/&lt;service_id_hex&gt;</code> for peer discovery.</p>

<h3>9.3 &ensp;Connection</h3>

<p>The Grid uses <strong>libp2p</strong> with the following transports:</p>

<ul>
<li><strong>QUIC</strong> (<code>/quic-v1</code>): Primary transport.</li>
<li><strong>TCP + Noise + Yamux</strong>: Fallback transport.</li>
</ul>

<p>Default listen address: <code>/ip4/0.0.0.0/udp/3690/quic-v1</code>.</p>

<h3>9.4 &ensp;Protocols</h3>

<table>
<tr><th>Protocol String</th><th>Type</th><th>Purpose</th></tr>
<tr><td><code>/grid/sector/1.0.0</code></td><td>Request-response</td><td>Client &harr; ZODE sector ops</td></tr>
<tr><td><code>/grid/kad/1.0.0</code></td><td>Kademlia DHT</td><td>Peer discovery</td></tr>
<tr><td>GossipSub</td><td>Pub/sub</td><td>Data propagation</td></tr>
<tr><td>HTTP (<code>/services/</code>)</td><td>Request-response</td><td>Service endpoints (&sect;12)</td></tr>
</table>

<h3>9.5 &ensp;GossipSub Configuration</h3>

<p>Message authentication: signed (libp2p keypair). Heartbeat interval: 10&nbsp;s. Validation mode: permissive. Message ID: hash of message data (content-based dedup).</p>

<h3>9.6 &ensp;Peer Discovery</h3>

<p>ZODES accept bootstrap peer multiaddrs in configuration. On startup, the ZODE dials each bootstrap peer. When Kademlia is enabled, the ZODE seeds the routing table, triggers initial <code>bootstrap()</code>, and periodically performs random walk queries (default: 30&nbsp;s interval).</p>

<table>
<tr><th>Parameter</th><th>Default</th></tr>
<tr><td>Protocol name</td><td><code>/grid/kad/1.0.0</code></td></tr>
<tr><td>Query timeout</td><td>60 s</td></tr>
<tr><td>Mode</td><td>Server (ZODES) / Client (SDK)</td></tr>
<tr><td>Random walk interval</td><td>30 s</td></tr>
<tr><td>Max concurrent dials</td><td>8</td></tr>
</table>

<h2>10 &ensp;Wire Protocol</h2>

<p>The sector protocol is the primary client-to-ZODE interface, operating over <code>/grid/sector/1.0.0</code>.</p>

<h3>10.1 &ensp;Request Envelope</h3>

<pre><code>SectorRequest = Append(SectorAppendRequest)
  | ReadLog(SectorReadLogRequest)
  | LogLength(SectorLogLengthRequest)
  | BatchAppend(SectorBatchAppendRequest)
  | BatchLogLength(SectorBatchLogLengthRequest)</code></pre>

<h3>10.2 &ensp;Response Envelope</h3>

<p>Response variants correspond 1:1 to request variants.</p>

<h3>10.3 &ensp;Append</h3>

<p><strong>Request:</strong></p>

<table>
<tr><th>Field</th><th>Type</th><th>Description</th></tr>
<tr><td><code>program_id</code></td><td>bytes(32)</td><td>Target program</td></tr>
<tr><td><code>sector_id</code></td><td>bytes(32)</td><td>Target sector</td></tr>
<tr><td><code>entry</code></td><td>byte string</td><td>Encrypted payload</td></tr>
<tr><td><code>shape_proof</code></td><td>optional</td><td>ShapeProof (&sect;8)</td></tr>
</table>

<p><strong>Response:</strong> <code>ok</code> (boolean), <code>index</code> (optional uint64), <code>error_code</code> (optional).</p>

<h3>10.4 &ensp;ReadLog</h3>

<p><strong>Request:</strong> <code>program_id</code>, <code>sector_id</code>, <code>from_index</code> (uint64), <code>max_entries</code> (uint32, capped at 64). <strong>Response:</strong> <code>entries</code> (array of byte strings), <code>error_code</code> (optional). Empty array if sector does not exist.</p>

<h3>10.5 &ensp;LogLength</h3>

<p><strong>Request:</strong> <code>program_id</code>, <code>sector_id</code>. <strong>Response:</strong> <code>length</code> (uint64), <code>error_code</code> (optional).</p>

<h3>10.6 &ensp;BatchAppend</h3>

<p><strong>Request:</strong> <code>program_id</code>, <code>entries</code> (array of <code>BatchAppendEntry</code>, up to 64). Each entry: <code>sector_id</code>, <code>entry</code>, optional <code>shape_proof</code>. <strong>Response:</strong> <code>results</code> (array of <code>AppendResult</code>: <code>ok</code>, <code>index</code>, <code>error_code</code>).</p>

<h3>10.7 &ensp;BatchLogLength</h3>

<p><strong>Request:</strong> <code>program_id</code>, <code>sector_ids</code> (array of bytes(32), up to 64). <strong>Response:</strong> <code>results</code> (array of <code>LogLengthResult</code>: <code>length</code>, <code>error_code</code>).</p>

<h3>10.8 &ensp;Batch Limits</h3>

<p>Maximum <strong>64 entries</strong> and <strong>4 MB total payload</strong> per batch. ZODES MUST reject with <code>BatchTooLarge</code>.</p>

<h3>10.9 &ensp;Error Codes</h3>

<table>
<tr><th>Code</th><th>Meaning</th></tr>
<tr><td><code>StorageFull</code></td><td>Storage capacity exceeded</td></tr>
<tr><td><code>ProofInvalid</code></td><td>Shape proof verification failed</td></tr>
<tr><td><code>PolicyReject</code></td><td>Policy violation</td></tr>
<tr><td><code>NotFound</code></td><td>Data not present</td></tr>
<tr><td><code>InvalidPayload</code></td><td>Malformed request or oversized entry</td></tr>
<tr><td><code>ProgramMismatch</code></td><td>Wrong program for subscription</td></tr>
<tr><td><code>SlotOccupied</code></td><td>Reserved (write-once)</td></tr>
<tr><td><code>BatchTooLarge</code></td><td>Batch limits exceeded</td></tr>
<tr><td><code>ConditionFailed</code></td><td>Reserved (conditional write)</td></tr>
</table>

<p>Error codes are serialized as CBOR text strings.</p>

<h2>11 &ensp;Gossip Replication</h2>

<p>When a ZODE accepts an <code>Append</code> request, it publishes a <code>GossipSectorAppend</code> message to the program's GossipSub topic. Other subscribed ZODES store the entry automatically.</p>

<h3>11.1 &ensp;GossipSectorAppend</h3>

<table>
<tr><th>Field</th><th>Type</th><th>Description</th></tr>
<tr><td><code>program_id</code></td><td>bytes(32)</td><td>Program</td></tr>
<tr><td><code>sector_id</code></td><td>bytes(32)</td><td>Sector</td></tr>
<tr><td><code>index</code></td><td>uint64</td><td>Assigned log index</td></tr>
<tr><td><code>payload</code></td><td>byte string</td><td>Encrypted entry</td></tr>
<tr><td><code>shape_proof</code></td><td>optional</td><td>ShapeProof (&sect;8)</td></tr>
</table>

<h3>11.2 &ensp;Receiving ZODE Behavior</h3>

<ol>
<li><strong>Program check:</strong> Discard if not serving <code>program_id</code>.</li>
<li><strong>Sector filter:</strong> Check allowlist if configured.</li>
<li><strong>Entry size check:</strong> Discard if oversized.</li>
<li><strong>Shape proof:</strong> Verify if required; discard on failure.</li>
<li><strong>Idempotent insert:</strong> Store at given index if unoccupied; silently ignore byte-identical duplicates; on conflict, append at next available index.</li>
<li><strong>No re-gossip:</strong> GossipSub mesh handles fan-out.</li>
</ol>

<h2>12 &ensp;Services Layer</h2>

<p>The Services layer provides a framework for stateless servers that run on ZODES, use Programs for persistent state, and expose HTTP endpoints. Programs are passive descriptors that define storage schemas; Services are active processes with runtime lifecycle, request handling, and background tasks. A Service never holds authoritative local state&mdash;it reads and writes exclusively through Programs, so any ZODE running the same service can serve the same requests without migration or synchronization.</p>

<h3>12.1 &ensp;ServiceDescriptor and ServiceId</h3>

<p>A CBOR map with the following fields:</p>

<table>
<tr><th>Field</th><th>Type</th><th>Description</th></tr>
<tr><td><code>name</code></td><td>text string</td><td>Human-readable service name</td></tr>
<tr><td><code>version</code></td><td>text string</td><td>Semantic version</td></tr>
<tr><td><code>required_programs</code></td><td>list of ProgramId</td><td>Programs this service reads/writes (must already exist)</td></tr>
<tr><td><code>owned_programs</code></td><td>list of ProgramDescriptor</td><td>Programs this service defines; auto-registered when the service is enabled</td></tr>
</table>

<p>The <code>ServiceId</code> is derived as <code>SHA-256(CBOR(ServiceDescriptor))</code>, mirroring the ProgramId pattern (&sect;5.2). Services can both depend on existing Programs and bring their own storage schemas via <code>owned_programs</code>.</p>

<h3>12.2 &ensp;Service Trait</h3>

<p>Every service&mdash;native or WASM&mdash;implements four operations:</p>

<table>
<tr><th>Operation</th><th>Description</th></tr>
<tr><td><code>descriptor()</code></td><td>Returns the service&rsquo;s <code>ServiceDescriptor</code>; declares identity and program dependencies.</td></tr>
<tr><td><code>routes(ctx)</code></td><td>Returns an HTTP router mounted at <code>/services/{service_id_hex}/</code>.</td></tr>
<tr><td><code>on_start(ctx)</code></td><td>Called after ZODE boot; may spawn background tasks using a cancellation token for graceful shutdown.</td></tr>
<tr><td><code>on_stop()</code></td><td>Cleanup hook called during ZODE shutdown.</td></tr>
</table>

<h3>12.3 &ensp;ServiceContext and ProgramStore</h3>

<p>The <code>ServiceContext</code> is a service&rsquo;s interface to the ZODE. It provides:</p>

<ul>
<li><strong>ProgramStore</strong>&mdash;a key-value abstraction over sector append-logs. Keys map to <code>SectorId</code> via <code>SHA-256(key)</code>. <code>put</code> appends a new entry (latest entry = current value). <code>get</code> reads the last entry. <code>list</code> reads the full log history.</li>
<li><strong>Ephemeral tokens</strong>&mdash;HMAC-SHA256 signed, time-limited tokens for stateless short-lived flows (auth challenges, OAuth nonces). The client holds the token and presents it back; no server-side storage is required.</li>
<li><strong>Event broadcast</strong>&mdash;services emit <code>Started</code>, <code>Stopped</code>, and <code>RequestHandled</code> events.</li>
<li><strong>Shutdown token</strong>&mdash;cooperative cancellation for background tasks.</li>
</ul>

<h4>ProgramStore Operations</h4>

<table>
<tr><th>Operation</th><th>Behavior</th></tr>
<tr><td><code>get(key)</code></td><td>Derive <code>SectorId = SHA-256(key)</code>, read last log entry.</td></tr>
<tr><td><code>put(key, value)</code></td><td>Derive <code>SectorId</code>, append value to sector log.</td></tr>
<tr><td><code>list(key)</code></td><td>Read all entries for the derived sector (full history).</td></tr>
<tr><td><code>list_from(key, from)</code></td><td>Read entries starting from a given index.</td></tr>
<tr><td><code>len(key)</code></td><td>Return the number of entries for the derived sector.</td></tr>
</table>

<h3>12.4 &ensp;ServiceRegistry</h3>

<p>The <code>ServiceRegistry</code> manages the lifecycle of all active services on a ZODE:</p>

<ul>
<li><strong>Register</strong>&mdash;compute <code>ServiceId</code>, reject duplicates, store the service.</li>
<li><strong>Start all</strong>&mdash;create a <code>ServiceContext</code> per service, call <code>on_start</code>, emit <code>Started</code> event.</li>
<li><strong>Stop all</strong>&mdash;cancel background tasks, call <code>on_stop</code>, emit <code>Stopped</code> event.</li>
<li><strong>Merged router</strong>&mdash;build a combined HTTP router with each service nested at <code>/services/{service_id_hex}/</code>.</li>
<li><strong>Required programs</strong>&mdash;collect the union of all registered services&rsquo; required and owned program IDs for topic subscription.</li>
</ul>

<h3>12.5 &ensp;HTTP Integration</h3>

<p>Service HTTP routes are merged into the same server that hosts the JSON-RPC sector endpoint. The resulting route layout is:</p>

<pre><code>POST /rpc                           -- JSON-RPC sector operations (&sect;10)
GET|POST /services/{service_id}/... -- per-service endpoints
</code></pre>

<p>Each service defines its own sub-routes (e.g. <code>/resolve</code>, <code>/health</code>, <code>/messages</code>). The ZODE handles TLS, CORS, and connection management; services only see deserialized HTTP requests.</p>

<h3>12.6 &ensp;WASM Runtime</h3>

<p>The Services layer supports a sandboxed WASM runtime for third-party services using the WebAssembly Component Model. A WIT (WebAssembly Interface Types) contract defines the host&ndash;guest boundary:</p>

<p><strong>Host-provided imports:</strong></p>

<table>
<tr><th>Interface</th><th>Functions</th><th>Description</th></tr>
<tr><td><code>store</code></td><td><code>get</code>, <code>put</code>, <code>list-entries</code>, <code>list-from</code>, <code>entry-count</code></td><td>Key-value access to Grid Programs</td></tr>
<tr><td><code>ephemeral</code></td><td><code>create-token</code>, <code>verify-token</code></td><td>Signed time-limited tokens</td></tr>
</table>

<p><strong>Guest-exported interface:</strong></p>

<table>
<tr><th>Function</th><th>Description</th></tr>
<tr><td><code>get-descriptor()</code></td><td>Returns the service descriptor</td></tr>
<tr><td><code>handle-request(req)</code></td><td>Processes an HTTP request and returns a response</td></tr>
<tr><td><code>on-start()</code></td><td>Lifecycle hook at service startup</td></tr>
<tr><td><code>on-stop()</code></td><td>Lifecycle hook at service shutdown</td></tr>
</table>

<p>WASM services are subject to resource limits: CPU fuel metering, memory caps, and per-request wall-clock timeouts. A misbehaving module is terminated without affecting the ZODE or other services.</p>

<h3>12.7 &ensp;Standard Services</h3>

<p>Two services are registered by default:</p>

<table>
<tr><th>Service</th><th>Required Programs</th><th>Endpoints</th></tr>
<tr><td><strong>Identity</strong> (v1.0.0)</td><td>ZID v1</td><td><code>POST /resolve</code>, <code>GET /health</code></td></tr>
<tr><td><strong>Interlink</strong> (v1.0.0)</td><td>Interlink v2</td><td><code>GET /messages</code>, <code>GET /health</code></td></tr>
</table>

<p>The Identity service wraps the ZID Program with a DID resolution HTTP API. The Interlink service exposes channel message retrieval over HTTP. Both are native (compiled) services and are always registered on ZODE startup.</p>

<h3>12.8 &ensp;Programs vs. Services</h3>

<table>
<tr><th>Aspect</th><th>Program</th><th>Service</th></tr>
<tr><td>Nature</td><td>Passive descriptor (schema + proof config)</td><td>Active process (server, compute)</td></tr>
<tr><td>State</td><td>Defines storage format</td><td>Stateless; reads/writes via Programs</td></tr>
<tr><td>Identity</td><td><code>ProgramId = SHA-256(descriptor)</code></td><td><code>ServiceId = SHA-256(descriptor)</code></td></tr>
<tr><td>Runs on</td><td>Nothing (specification only)</td><td>ZODE nodes</td></tr>
<tr><td>Exposed API</td><td>None (sector protocol only)</td><td>HTTP routes, background tasks</td></tr>
</table>

<h2>13 &ensp;ZODE Behavior</h2>

<h3>13.1 &ensp;Startup Sequence</h3>

<ol>
<li>Open persistent storage.</li>
<li>Start libp2p swarm (GossipSub, request-response, Kademlia).</li>
<li>Build <code>ServiceRegistry</code>; register default services (Identity, Interlink).</li>
<li>Compute effective topic set: default programs &cup; configured programs &cup; service-required programs.</li>
<li>Subscribe to each GossipSub topic.</li>
<li>Start all registered services (<code>on_start</code>); build merged HTTP router.</li>
<li>Start RPC server with sector endpoint and service routes merged.</li>
<li>Dial bootstrap peers.</li>
<li>If Kademlia enabled, seed routing table and bootstrap.</li>
<li>Enter event loop.</li>
</ol>

<h3>13.2 &ensp;Event Loop</h3>

<p>The ZODE continuously processes: incoming sector requests, gossip messages, peer events, Kademlia discovery, publish queue, service events, and shutdown signals.</p>

<h3>13.3 &ensp;Append + Gossip Flow</h3>

<p>On Append: (1) validate program, sector filter, entry size, shape proof; (2) append to local storage; (3) send success response. Gossip propagation is <strong>client-triggered</strong>: after successful append, the client publishes <code>GossipSectorAppend</code> to the program topic.</p>

<h3>13.4 &ensp;Shutdown Sequence</h3>

<p>On shutdown: (1) cancel service shutdown tokens; (2) call <code>on_stop</code> on each registered service; (3) stop the RPC server; (4) close the libp2p swarm; (5) flush and close persistent storage.</p>

<h2>14 &ensp;Visibility and Privacy Properties</h2>

<h3>What a ZODE can see</h3>

<table>
<tr><th>Information</th><th>Visible?</th></tr>
<tr><td><code>program_id</code></td><td>Yes &mdash; routing and policy</td></tr>
<tr><td><code>sector_id</code></td><td>Yes &mdash; opaque 32 bytes</td></tr>
<tr><td>Payload size</td><td>Yes &mdash; mitigated by padding</td></tr>
<tr><td>Entry timing</td><td>Yes &mdash; append/read arrival</td></tr>
<tr><td>Batched sector IDs</td><td>Yes &mdash; within one request</td></tr>
<tr><td>Client IP</td><td>Yes &mdash; transport-level</td></tr>
<tr><td>Service requests</td><td>Yes &mdash; ZODE routes HTTP to services</td></tr>
</table>

<h3>What a ZODE cannot see</h3>

<table>
<tr><th>Information</th><th>Why</th></tr>
<tr><td>Entry content/structure</td><td>Encrypted (XChaCha20/Poseidon)</td></tr>
<tr><td>Author identity</td><td>Inside encrypted payload</td></tr>
<tr><td>Access control</td><td>Key material never on wire</td></tr>
<tr><td>Sector relationships</td><td>HKDF-derived IDs are unlinkable</td></tr>
<tr><td>Ordering/timestamps</td><td>Inside encrypted payload</td></tr>
</table>

<h2>15 &ensp;Security Considerations</h2>

<ul>
<li><strong>No transport anonymity.</strong> IP addresses are visible. Onion routing is out of scope.</li>
<li><strong>Timing correlation.</strong> A ZODE can correlate writes/reads from the same connection.</li>
<li><strong>No wire-level write authorization.</strong> Any client with a ProgramId can append. Access control is application-layer.</li>
<li><strong>Gossip propagation delay.</strong> Entries initially exist on one ZODE. Clients MAY multi-send.</li>
<li><strong>Key compromise.</strong> NeuralKey compromise implies all derived keys are compromised. Shamir splitting mitigates single-point-of-failure.</li>
<li><strong>Post-quantum readiness.</strong> Hybrid constructions require breaking both classical and PQ components.</li>
<li><strong>WASM service isolation.</strong> Sandboxed WASM services are subject to fuel metering, memory limits, and wall-clock timeouts. A misbehaving module cannot affect the ZODE or other services, but resource exhaustion within limits is possible.</li>
<li><strong>Service statefulness.</strong> Services are stateless by construction; all persistent state flows through Programs. A compromised service cannot corrupt state beyond what its declared Programs allow.</li>
</ul>

<h2>16 &ensp;Interoperability Requirements</h2>

<p>A conforming Grid implementation MUST:</p>

<ol>
<li>Serialize all protocol messages as deterministic CBOR (RFC&nbsp;8949 &sect;4.2.1).</li>
<li>Derive ProgramIds as <code>SHA-256(CBOR(ProgramDescriptor))</code>.</li>
<li>Use HKDF-SHA256 with exact domain separation strings (&sect;4.2).</li>
<li>Produce hybrid signatures: Ed25519 (64&nbsp;B) + ML-DSA-65 (3,309&nbsp;B); both must verify.</li>
<li>Perform hybrid key encapsulation: X25519 + ML-KEM-768 via HKDF (&sect;4.5).</li>
<li>Use XChaCha20-Poly1305 or Poseidon sponge per ProgramDescriptor.</li>
<li>Implement the padding bucket scheme (&sect;7.4).</li>
<li>Reject non-32-byte sector IDs.</li>
<li>Use <code>/grid/sector/1.0.0</code> for sector request-response.</li>
<li>Use <code>/grid/kad/1.0.0</code> for Kademlia DHT.</li>
<li>Format GossipSub topics as <code>prog/&lt;64_hex_chars&gt;</code>.</li>
<li>Serialize <code>GossipSectorAppend</code> as CBOR.</li>
<li>Enforce batch limits: 64 entries, 4&nbsp;MB total.</li>
<li>Accept gossip with conflict resolution per &sect;11.2.</li>
<li>Derive ServiceIds as <code>SHA-256(CBOR(ServiceDescriptor))</code>.</li>
<li>Mount service HTTP routes at <code>/services/{service_id_hex}/</code> alongside the JSON-RPC endpoint.</li>
<li>Format service GossipSub topics as <code>svc/&lt;64_hex_chars&gt;</code>.</li>
<li>Map ProgramStore keys to SectorIds via <code>SHA-256(key)</code>; <code>put</code> appends, <code>get</code> reads last entry.</li>
</ol>

<h2>Version History</h2>

<table>
<tr><th>Version</th><th>Date</th><th>Changes</th></tr>
<tr><td>0.1.0</td><td>January 2025</td><td>Initial draft. Core protocol: serialization (CBOR), identifiers, cryptographic primitives, sector encryption, padding, key wrapping, storage model, wire protocol, GossipSub replication, shape proofs (Groth16), and standard programs (ZID, Interlink).</td></tr>
<tr><td>0.2.0</td><td>February 2025</td><td>Sector ID derivation. DID encoding. Shamir secret sharing for NeuralKey backup. Expanded ZODE behavior specification. Visibility and privacy properties. Security considerations. Interoperability requirements checklist.</td></tr>
<tr><td>0.3.0</td><td>March 2026</td><td>Services layer. Stateless servers on ZODES with ProgramStore key-value abstraction, HTTP endpoints, WASM runtime (WIT contract). ServiceDescriptor, ServiceId, ServiceRegistry. Standard services: Identity and Interlink. Service GossipSub topics. Updated ZODE startup/shutdown.</td></tr>
<tr><td>0.4.0</td><td>March 2026</td><td>Added version history. Versioned output filenames.</td></tr>
<tr><td>0.5.0</td><td>March 2026</td><td>Reorganized document by conceptual layers: identity (&sect;4) &rarr; programs (&sect;5) &rarr; sectors (&sect;6) &rarr; encryption &amp; signing (&sect;7) &rarr; shape proofs (&sect;8) &rarr; networking (&sect;9) &rarr; wire protocol (&sect;10) &rarr; gossip (&sect;11) &rarr; services (&sect;12) &rarr; ZODE behavior (&sect;13). Merged encryption and signing into unified &sect;7. Merged identifiers into their owning sections. Moved shape proofs before networking. Standard programs now in &sect;5 alongside the program concept. All cross-references updated.</td></tr>
<tr><td>0.6.0</td><td>March 2026</td><td>Rewrote abstract. Reframed from &ldquo;encrypted storage network&rdquo; to &ldquo;secure peer-to-peer compute network built on zero-knowledge proofs and post-quantum cryptography.&rdquo; Defined the three core primitives (Programs, Sectors, Services) explicitly. Added proofs as the connective layer between stateless services, verifiable execution, and encrypted storage. Removed &ldquo;no consensus, no tokens, no global state&rdquo; framing from abstract.</td></tr>
</table>

</div>

</body>
</html>"""


CDP_PORT = 9333

FOOTER_TEMPLATE = (
    '<div style="width:100%;font-size:10px;color:#000;font-family:\'Times New Roman\',Times,serif;'
    'box-sizing:border-box;">'
    '<div style="width:calc(100% - 124px);margin:0 auto;display:flex;align-items:center;">'
    '<span style="flex:1;text-align:left;">'
    f"v{VERSION} :: 06-2026 :: Draft"
    "</span>"
    '<span style="flex:0 0 auto;text-align:center;">'
    "THE GRID"
    "</span>"
    '<span style="flex:1;text-align:right;">'
    '<span class="pageNumber"></span>'
    "</span>"
    "</div>"
    "</div>"
)


def _wait_for_devtools(port, retries=40, delay=0.5):
    """Poll until Edge DevTools is reachable and return the page WS URL."""
    for _ in range(retries):
        time.sleep(delay)
        try:
            resp = urllib.request.urlopen(f"http://127.0.0.1:{port}/json")
            for target in json.loads(resp.read()):
                if target.get("type") == "page":
                    return target["webSocketDebuggerUrl"]
        except Exception:
            pass
    return None


def main():
    out_dir = pathlib.Path(__file__).parent
    html_path = out_dir / f"grid-protocol-whitepaper-v{VERSION}.html"
    pdf_path = out_dir / f"grid-protocol-whitepaper-v{VERSION}.pdf"

    html_path.write_text(HTML_CONTENT, encoding="utf-8")
    print(f"Wrote HTML -> {html_path}")

    try:
        import websocket
    except ImportError:
        print("Installing websocket-client...")
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "-q", "websocket-client"]
        )
        import websocket

    html_uri = html_path.resolve().as_uri()
    tmp_profile = tempfile.mkdtemp(prefix="edge_wp_")

    print("Launching Edge headless (CDP)...")
    proc = subprocess.Popen(
        [
            EDGE,
            "--headless",
            "--disable-gpu",
            f"--remote-debugging-port={CDP_PORT}",
            f"--user-data-dir={tmp_profile}",
            "--remote-allow-origins=*",
            "--no-first-run",
            "--no-default-browser-check",
            html_uri,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        ws_url = _wait_for_devtools(CDP_PORT)
        if not ws_url:
            print("ERROR: Could not connect to Edge DevTools")
            sys.exit(1)

        time.sleep(3)

        ws = websocket.create_connection(ws_url, timeout=60)

        ws.send(
            json.dumps(
                {
                    "id": 1,
                    "method": "Page.printToPDF",
                    "params": {
                        "displayHeaderFooter": True,
                        "headerTemplate": "<span></span>",
                        "footerTemplate": FOOTER_TEMPLATE,
                        "paperWidth": 8.5,
                        "paperHeight": 11.0,
                        "marginTop": 0.709,
                        "marginBottom": 1.102,
                        "marginLeft": 0.866,
                        "marginRight": 0.866,
                        "printBackground": True,
                    },
                }
            )
        )

        while True:
            msg = json.loads(ws.recv())
            if msg.get("id") == 1:
                break

        ws.close()

        if "error" in msg:
            print(f"CDP error: {msg['error']}")
            sys.exit(1)

        pdf_data = base64.b64decode(msg["result"]["data"])
        pdf_path.write_bytes(pdf_data)

        size_kb = len(pdf_data) / 1024
        print(f"Wrote PDF  -> {pdf_path}  ({size_kb:.0f} KB)")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp_profile, ignore_errors=True)


if __name__ == "__main__":
    main()
