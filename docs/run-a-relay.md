# Run a Relay

This guide covers how to run `grid-relayd`, the z2z relay that lets zodes
behind NAT reach each other. It covers local hosting, cloud deployment,
firewall rules and how to check that the relay works.

- [How the relay works](#how-the-relay-works)
- [Prerequisites](#prerequisites)
- [Build and Run](#build-and-run)
- [The relay's z2z address](#the-relays-z2z-address)
- [Host Locally](#host-locally)
- [Host in the Cloud](#host-in-the-cloud)
- [Firewall and Network Rules](#firewall-and-network-rules)
- [Configure Zodes to Use the Relay](#configure-zodes-to-use-the-relay)
- [Test Relay Connectivity](#test-relay-connectivity)
- [Troubleshooting](#troubleshooting)

## How the relay works

`grid-relayd` is a z2z node (`crates/z2z`) with the relay server enabled
(protocol `0x0004`, see `docs/spec/v0.3.0/z2z.md`, "Peers and relay"):

- A zode connects to the relay over z2z (ML-KEM-1024 and ML-DSA-87
  handshake) and reserves a slot. Its relayed address is
  `z2z://<zode node id>@relay/<relay node id>@<relay host>:<port>`.
- Another zode dials that address. The relay opens a circuit and forwards
  bytes. The two zodes run their own z2z handshake through the circuit, so
  the relay forwards only ciphertext and cannot read or change traffic.
- The relay answers peer exchange, so zodes learn each other's relayed
  addresses from it. It never dials out.
- A reservation lasts 1 hour (a zode renews it by reserving again) and
  only while the zode's connection to the relay is up.

**There is no default relay.** No relay address is built into zodes or the
code. Operators run their own relay and pass its z2z address to their zodes.

## Prerequisites

- Rust toolchain from the workspace (`rust-version` in `Cargo.toml`).
- Publicly reachable host for production use (VPS or cloud VM).
- A fixed public IP or DNS name for your relay host.

Build the relay binary:

```sh
cargo build --release -p grid-relayd
```

Binary path:

- Linux/macOS: `target/release/grid-relayd`
- Windows: `target\release\grid-relayd.exe`

## Build and Run

Minimal run command:

```sh
cargo run -p grid-relayd -- --listen 0.0.0.0:3691 --public-host relay.example.org
```

With environment variables:

```sh
GRID_RELAY_LISTEN=0.0.0.0:3691 \
GRID_RELAY_PUBLIC_HOST=relay.example.org \
GRID_RELAY_KEY_FILE=/var/lib/grid-relayd/keypair \
GRID_RELAY_LOG=info \
GRID_RELAY_MAX_RESERVATIONS=256 \
GRID_RELAY_MAX_CIRCUITS=512 \
GRID_RELAY_MAX_CIRCUIT_SECS=3600 \
GRID_RELAY_MAX_CIRCUIT_BYTES=1073741824 \
cargo run -p grid-relayd
```

Options:

| CLI flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `--listen` | `GRID_RELAY_LISTEN` | `0.0.0.0:3691` | TCP socket address to listen on, `ip:port` (IPv6 as `[::]:3691`). |
| `--public-host` | `GRID_RELAY_PUBLIC_HOST` | none | Public IP or DNS name zodes dial. Used to build the relay's z2z address; an IP is also put in the relay's signed peer record. |
| `--log` | `GRID_RELAY_LOG` | `RUST_LOG`, then `info` | Log filter. Peer connects and disconnects log at `debug`. |
| `--key-file` | `GRID_RELAY_KEY_FILE` | `/var/lib/grid-relayd/keypair` | Relay identity key file (see below). |
| `--max-reservations` | `GRID_RELAY_MAX_RESERVATIONS` | `128` | Max live reservations, 1 to 100000. |
| `--max-circuits` | `GRID_RELAY_MAX_CIRCUITS` | `256` | Max open relay circuits, 1 to 100000 (at most 16 per connection). |
| `--max-circuit-secs` | `GRID_RELAY_MAX_CIRCUIT_SECS` | `3600` (1 hour) | Max lifetime of one circuit, 1 to 86400 seconds. |
| `--max-circuit-bytes` | `GRID_RELAY_MAX_CIRCUIT_BYTES` | `1073741824` (1 GiB) | Max bytes relayed over one circuit (both directions summed), 1 to 17179869184 (16 GiB). |
| `--print-addr` | none | off | Print the node id and z2z address for the existing key file, then exit. |

Notes:

- CLI values override `GRID_RELAY_*` environment variables.
- `GRID_RELAY_LOG` falls back to `RUST_LOG` when unset.
- The relay closes a circuit when it reaches either circuit cap. Peers then
  open a new circuit. Zero is not allowed for any limit, so a circuit can
  never be unlimited.
- The relay accepts up to `max-reservations + max-circuits` inbound
  connections (at least 64): one per reserved zode plus one per dialer.
- The relay stops at startup with an error naming the variable when a value
  is invalid or out of range. `--listen` takes a socket address; the old
  multiaddr form (`/ip4/0.0.0.0/tcp/3691`) is refused.
- The relay runs until Ctrl-C or SIGTERM.

### Identity key file

The key file holds the relay's private key: exactly 32 bytes, the raw
ML-DSA-87 seed. It fixes the relay's node id, which is the SHA3-256
fingerprint of the ML-DSA-87 public key, and so its z2z address. The relay
creates the file with a fresh random seed on first start.

On Linux and macOS:

- A new key file is created with mode `0600` (owner read and write only).
- A directory the relay creates for the key file gets mode `0700`. An
  existing directory keeps its mode.
- If an existing key file can be read by group or others, the relay
  changes it to `0600` at startup and logs a warning. If it cannot change
  the mode (for example the file belongs to another user), it refuses to
  start.
- A key file that is not exactly 32 bytes is refused. That includes the
  libp2p keypair written by relays from before z2z. Delete the old file and
  restart: the relay creates a new identity, so its node id and z2z address
  change, and zodes need the new address.

Run the relay as the user that owns the key file, and back the file up
privately. Anyone with a copy can impersonate the relay.

## The relay's z2z address

Zodes reach the relay at:

```text
z2z://<relay node id, 64 lowercase hex>@<public host>:<port>
```

The dialing zode checks that the relay's handshake key matches the node id,
so the address must carry the right id.

- At startup the relay logs `relay z2z address` with the full address when
  it knows the host: the `--public-host` value, or the listen IP if it is
  not `0.0.0.0` or `::`. Otherwise it logs the node id and asks for
  `--public-host`.
- `grid-relayd --print-addr` prints the address without starting the relay
  (it reads the key file and never creates one; pass the same `--key-file`,
  `--listen` and `--public-host` as the service):

  ```sh
  sudo -u grid grid-relayd --print-addr \
    --key-file /var/lib/grid-relayd/keypair \
    --listen 0.0.0.0:3691 --public-host relay.example.org
  ```

  Output:

  ```text
  node id: <64 hex>
  address: z2z://<64 hex>@relay.example.org:3691
  ```

## Host Locally

Use local hosting for development and LAN tests.

1. Start relay:

   ```sh
   cargo run -p grid-relayd -- --listen 127.0.0.1:3691 --key-file ./relay.key
   ```

2. Copy the `relay z2z address` line from the log, for example
   `z2z://<relay node id>@127.0.0.1:3691`.
3. Configure local zodes with:

   - `--enable-relay`
   - `--relay z2z://<relay node id>@127.0.0.1:3691`

## Host in the Cloud

Use a VM with a public IP (AWS EC2, GCP Compute Engine, Azure VM, DigitalOcean, etc.).
For AWS, the scripts in `deploy/aws/relay` do all of this (see its README).

Recommended baseline:

- 1 vCPU / 1 GB RAM for small test traffic.
- Linux host.
- systemd service for auto-restart.

Example systemd unit (`/etc/systemd/system/grid-relayd.service`):

```ini
[Unit]
Description=GRID z2z relay service
After=network-online.target
Wants=network-online.target

[Service]
User=grid
Group=grid
WorkingDirectory=/opt/the-grid
Environment=GRID_RELAY_LISTEN=0.0.0.0:3691
Environment=GRID_RELAY_PUBLIC_HOST=<public IP or DNS name>
Environment=GRID_RELAY_KEY_FILE=/var/lib/grid-relayd/keypair
Environment=GRID_RELAY_LOG=info
Environment=GRID_RELAY_MAX_RESERVATIONS=256
Environment=GRID_RELAY_MAX_CIRCUITS=512
Environment=GRID_RELAY_MAX_CIRCUIT_SECS=3600
Environment=GRID_RELAY_MAX_CIRCUIT_BYTES=1073741824
ExecStart=/opt/the-grid/target/release/grid-relayd
Restart=always
RestartSec=3
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Then create the key directory, owned by the service user and closed to
everyone else, and start the service:

```sh
sudo install -d -m 0700 -o grid -g grid /var/lib/grid-relayd
sudo systemctl daemon-reload
sudo systemctl enable --now grid-relayd
sudo systemctl status grid-relayd
sudo journalctl -u grid-relayd | grep 'relay z2z address'
```

## Firewall and Network Rules

The relay uses one TCP port; there is no UDP or QUIC.

If the relay listens on `0.0.0.0:3691`, configure:

- Cloud security group / network ACL: allow inbound `TCP 3691`.
- Host firewall (ufw/firewalld/iptables/Windows Defender): allow inbound `TCP 3691`.
- Outbound: allow established egress (default allow is usually fine).

Linux `ufw` example:

```sh
sudo ufw allow 3691/tcp
sudo ufw status
```

Windows PowerShell example (Admin):

```powershell
New-NetFirewallRule -DisplayName "GRID Relay TCP 3691" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3691
```

## Configure Zodes to Use the Relay

Zodes have no relay unless you give them one. Pass your relay's z2z
address.

CLI example:

```sh
cargo run -p zode-cli -- \
  --enable-relay \
  --relay z2z://<relay node id>@<relay public host>:3691 \
  --bootstrap z2z://<bootstrap node id>@<bootstrap host>:<port>
```

`zode-bin` example:

- Open Settings -> Relay.
- Enable relay transport.
- Add the relay's z2z address, `z2z://<relay node id>@<host>:<port>`.
- Restart ZODE from Settings.

## Test Relay Connectivity

Use two NAT-restricted (or no direct route) zodes and one public relay.

### Quick functional check

1. Start the relay on a public host and note its z2z address.
2. Start zode A and zode B with the same `--relay` address.
3. Confirm both reserve on the relay and connect to each other in logs/UI.
4. Send traffic (for example Interlink messages) and verify delivery.

The automated version of this check is the `grid-relayd` test
`hidden_nodes_talk_through_the_relay_binary` (`cargo test -p grid-relayd`):
it starts the relay in-process, two nodes without listeners reserve on it,
dial each other through it and exchange requests.

### Verification checklist

- The relay log shows `relay listening` and `relay z2z address`.
- With `GRID_RELAY_LOG=debug`, the relay logs `peer connected` for each zode.
- No persistent dial errors to the relay address on the zodes.
- Data propagation works even when direct peer-to-peer path is unavailable.

## Troubleshooting

- Zodes cannot dial the relay:
  - Check the public IP/DNS name and port in the address.
  - Check the node id in the address matches `grid-relayd --print-addr`
    (a wrong id fails the handshake).
  - Verify firewall/security-group inbound rules.
- Relay refuses to start with "not a 32-byte ML-DSA-87 seed":
  - The key file is from a pre-z2z (libp2p) relay. Delete it, restart, and
    give zodes the new address.
- Relay starts but no incoming peers:
  - Confirm external reachability from another host (`nc -vz <host> 3691`).
  - Check cloud provider network ACL and host firewall.
- Invalid env values:
  - `grid-relayd` exits fast with explicit variable name and parse error.
- Too much log noise:
  - Set `GRID_RELAY_LOG=warn` or `RUST_LOG=warn`.
