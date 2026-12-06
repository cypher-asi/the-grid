# AWS Relay Deployment

This folder contains numbered scripts for deploying `grid-relayd`, the z2z relay, to an AWS EC2 instance. See `docs/run-a-relay.md` for what the relay does and its options.

## Stages

Run scripts in this order:

1. `01-check-prereqs.sh`
2. `02-create-security-group.sh`
3. `03-launch-instance.sh`
4. `04-build-relay.sh`
5. `05-deploy-service.sh`
6. `06-verify.sh`

## Quick Start

Auth-only path (auto-discovery defaults):

```bash
cd deploy/aws/relay
bash 01-check-prereqs.sh
SSH_INGRESS_CIDR=203.0.113.7/32 bash 02-create-security-group.sh   # your address range
bash 03-launch-instance.sh
bash 04-build-relay.sh
bash 05-deploy-service.sh
bash 06-verify.sh
```

Optional custom path with explicit `.env` overrides:

```bash
cd deploy/aws/relay
cp 00-env.example .env
# edit only the values you want to override

bash 01-check-prereqs.sh
bash 02-create-security-group.sh
bash 03-launch-instance.sh
bash 04-build-relay.sh
bash 05-deploy-service.sh
bash 06-verify.sh
```

## Notes

- Scripts use AWS CLI and SSH.
- State is written to `.state` in this directory. `.state`, `.env`, `.keys/` and `artifacts/` are ignored by git and must never be committed.
- Stage 02 opens SSH only to `SSH_INGRESS_CIDR` (set in `.env` or the environment), which is required when it creates the security group; `0.0.0.0/0` is refused.
- `EC2_VPC_ID`, `EC2_SUBNET_ID`, and `EC2_AMI_ID` auto-resolve when omitted.
- If key settings are omitted, stage 03 creates a temporary EC2 key pair and stores path in `.state`.
- `04-build-relay.sh` clones `zid` to `/opt/zid` and `the-grid` to `/opt/the-grid` on the Ubuntu host, then builds there.
- `05-deploy-service.sh` installs a `systemd` service named `grid-relayd` using the host-built binary. It listens on `RELAY_LISTEN_IP:RELAY_PORT` (a TCP socket address, default `0.0.0.0:3691`, passed as `GRID_RELAY_LISTEN`) and sets `GRID_RELAY_PUBLIC_HOST` to `RELAY_PUBLIC_HOST`, or to the instance's public IP when that is empty.
- `06-verify.sh` checks the service and prints the relay's z2z address, `z2z://<relay node id>@<public host>:<port>`, read with `grid-relayd --print-addr` on the host. Give that address to zodes with `--relay z2z://...`.
- There is no default relay: zodes have no built-in relay address, so every operator passes their own relay's z2z address. No relay host is currently deployed; these scripts are kept current so one can be stood up.
- Relay limits come from `.env`: `RELAY_MAX_RESERVATIONS`, `RELAY_MAX_CIRCUITS`, `RELAY_MAX_CIRCUIT_SECS` and `RELAY_MAX_CIRCUIT_BYTES`. Stage 05 passes them to the service as `GRID_RELAY_*` variables.
- Each relayed circuit is closed after `RELAY_MAX_CIRCUIT_SECS` seconds (default 3600, at most 86400) or `RELAY_MAX_CIRCUIT_BYTES` bytes (default 1 GiB, at most 16 GiB), whichever comes first. Zero is refused.
- The relay is a z2z node: zodes run an end-to-end ML-KEM-1024 + ML-DSA-87 handshake through it, so it forwards only ciphertext. Only TCP `RELAY_PORT` needs to be open (no UDP).
- The relay identity key is `RELAY_KEY_FILE` (default `/var/lib/grid-relayd/keypair`): exactly 32 bytes, the raw ML-DSA-87 seed, created by the relay on first start. Stage 05 creates its directory with mode `0700`, owned by the `grid` user. The relay creates the key with mode `0600`, and at startup it changes an existing key that group or others can read back to `0600`.
- A key file of any other size (the libp2p keypair of a pre-z2z relay) is refused by the relay, and stage 05 stops when it finds one. Delete it and run stage 05 again; the relay gets a new node id, so zodes need the new address from stage 06.
- The key file fixes the relay's node id and so its z2z address. Do not copy it off the host except to a private backup.
- Make scripts executable if needed: `chmod +x *.sh`.
