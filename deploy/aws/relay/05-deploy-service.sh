#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/lib.sh"
load_state

require_vars SSH_PRIVATE_KEY

: "${EC2_INSTANCE_ID:?Missing EC2_INSTANCE_ID in .state. Run 03-launch-instance.sh first.}"
: "${EC2_PUBLIC_IP:?Missing EC2_PUBLIC_IP in .state. Run 03-launch-instance.sh first.}"

KEY_PATH="${SSH_PRIVATE_KEY/#\~/${HOME}}"
REMOTE="${EC2_SSH_USER}@${EC2_PUBLIC_IP}"
LISTEN_ADDR="$(relay_listen_addr)"
PUBLIC_HOST="$(relay_public_host)"
KEY_DIR="$(dirname "${RELAY_KEY_FILE}")"

echo "Waiting for SSH on ${EC2_PUBLIC_IP}..."
for _ in {1..40}; do
  if ssh -i "${KEY_PATH}" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 "${REMOTE}" "echo ok" >/dev/null 2>&1; then
    break
  fi
  sleep 3
done

echo "Installing service (listen ${LISTEN_ADDR}, public host ${PUBLIC_HOST})..."
ssh -i "${KEY_PATH}" -o StrictHostKeyChecking=accept-new "${REMOTE}" "sudo bash -s" <<EOF
set -euo pipefail
test -f "${RELAY_BUILD_DIR}/target/release/grid-relayd"
sudo useradd --system --no-create-home --shell /usr/sbin/nologin grid 2>/dev/null || true
sudo install -m 0755 "${RELAY_BUILD_DIR}/target/release/grid-relayd" /usr/local/bin/grid-relayd
sudo install -d -m 0700 -o grid -g grid "${KEY_DIR}"
# The key file is a 32-byte ML-DSA-87 seed. A key of another size (a libp2p
# keypair from a pre-z2z relay) is refused by grid-relayd; stop here so the
# operator decides to delete it (the relay then gets a new identity).
if sudo test -f "${RELAY_KEY_FILE}" && [[ "\$(sudo stat -c %s "${RELAY_KEY_FILE}")" != "32" ]]; then
  echo "${RELAY_KEY_FILE} is not a 32-byte z2z relay key (old libp2p keypair?)." >&2
  echo "Delete it (sudo rm ${RELAY_KEY_FILE}) and run this stage again; the relay gets a new node id and z2z address." >&2
  exit 1
fi
sudo tee /etc/systemd/system/grid-relayd.service >/dev/null <<UNIT
[Unit]
Description=GRID z2z relay service
After=network-online.target
Wants=network-online.target

[Service]
User=grid
Group=grid
Environment=GRID_RELAY_LISTEN=${LISTEN_ADDR}
Environment=GRID_RELAY_PUBLIC_HOST=${PUBLIC_HOST}
Environment=GRID_RELAY_KEY_FILE=${RELAY_KEY_FILE}
Environment=GRID_RELAY_LOG=${RELAY_LOG}
Environment=GRID_RELAY_MAX_RESERVATIONS=${RELAY_MAX_RESERVATIONS}
Environment=GRID_RELAY_MAX_CIRCUITS=${RELAY_MAX_CIRCUITS}
Environment=GRID_RELAY_MAX_CIRCUIT_SECS=${RELAY_MAX_CIRCUIT_SECS}
Environment=GRID_RELAY_MAX_CIRCUIT_BYTES=${RELAY_MAX_CIRCUIT_BYTES}
ExecStart=/usr/local/bin/grid-relayd
Restart=always
RestartSec=3
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable grid-relayd
sudo systemctl restart grid-relayd
sleep 1
sudo systemctl --no-pager --full status grid-relayd
EOF

echo "Relay service deployed to ${EC2_PUBLIC_IP}. Run 06-verify.sh for its z2z address."
