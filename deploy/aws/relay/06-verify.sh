#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/lib.sh"
load_state

require_vars SSH_PRIVATE_KEY

: "${EC2_PUBLIC_IP:?Missing EC2_PUBLIC_IP in .state. Run 03-launch-instance.sh first.}"

KEY_PATH="${SSH_PRIVATE_KEY/#\~/${HOME}}"
REMOTE="${EC2_SSH_USER}@${EC2_PUBLIC_IP}"
LISTEN_ADDR="$(relay_listen_addr)"
PUBLIC_HOST="$(relay_public_host)"

echo "Checking service and listening socket..."
ssh -i "${KEY_PATH}" -o StrictHostKeyChecking=accept-new "${REMOTE}" "sudo systemctl is-active grid-relayd"
ssh -i "${KEY_PATH}" -o StrictHostKeyChecking=accept-new "${REMOTE}" "sudo ss -ltnp | grep :${RELAY_PORT} || true"

echo "Fetching recent logs..."
ssh -i "${KEY_PATH}" -o StrictHostKeyChecking=accept-new "${REMOTE}" \
  "sudo journalctl -u grid-relayd -n 80 --no-pager"

# The relay's node id comes from its key file; --print-addr reads it as the
# service user and prints the z2z address without starting a second relay.
ADDR_TEXT=$(ssh -i "${KEY_PATH}" -o StrictHostKeyChecking=accept-new "${REMOTE}" \
  "sudo -u grid /usr/local/bin/grid-relayd --print-addr --key-file '${RELAY_KEY_FILE}' --listen '${LISTEN_ADDR}' --public-host '${PUBLIC_HOST}'" 2>/dev/null || true)
RELAY_ADDR=$(printf '%s\n' "${ADDR_TEXT}" | awk '/^address: z2z:\/\//{print $2}')

echo
if [[ -n "${RELAY_ADDR}" ]]; then
  echo "Relay z2z address:"
  echo "  ${RELAY_ADDR}"
  echo
  echo "Give it to zodes with:"
  echo "  --relay ${RELAY_ADDR}"
else
  echo "Could not read the relay address. Check that ${RELAY_KEY_FILE} exists and look for"
  echo "the 'relay z2z address' line in: sudo journalctl -u grid-relayd"
  exit 1
fi
