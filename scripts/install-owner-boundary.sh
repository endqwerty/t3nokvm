#!/usr/bin/env bash
set -euo pipefail

# Installs a root-owned t3nokvm owner policy boundary at /var/db/t3nokvm.
# Run as root (sudo ./scripts/install-owner-boundary.sh) on macOS or Linux.
#
# Layout & permissions:
#   /var/db/t3nokvm              (0755, root)  - unprivileged agent users cannot unlink or replace files
#   /var/db/t3nokvm/owner.key    (0400, root)  - Ed25519 private key (ONLY owner/root can sign leases.json)
#   /var/db/t3nokvm/owner.pub    (0644, root)  - Ed25519 public key (unprivileged MCP verifies signatures, cannot forge)
#   /var/db/t3nokvm/leases.json  (0644, root)  - Ed25519 signed capability leases
#   /var/db/t3nokvm/KILL         (0644, root)  - optional root-owned emergency kill switch (--engage-kill)

STATE_DIR="${T3NOKVM_STATE_DIR:-/var/db/t3nokvm}"
BROKER_USER="${BROKER_USER:-root}"
ENGAGE_KILL="false"

for arg in "$@"; do
  case "$arg" in
    --engage-kill)
      ENGAGE_KILL="true"
      ;;
    -h|--help)
      echo "Usage: sudo $0 [--engage-kill]"
      echo "Optional env: T3NOKVM_STATE_DIR=/var/db/t3nokvm BROKER_USER=root"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: run this script as root (for example: sudo $0)." >&2
  exit 1
fi

ROOT_GROUP="root"
if [ "$(uname -s)" = "Darwin" ]; then
  ROOT_GROUP="wheel"
fi

echo "==> Installing t3nokvm owner trust boundary at ${STATE_DIR}"

install -d -m 0755 -o root -g "${ROOT_GROUP}" "${STATE_DIR}"

KEY_FILE="${STATE_DIR}/owner.key"
PUB_FILE="${STATE_DIR}/owner.pub"

if [ ! -f "${KEY_FILE}" ]; then
  echo "==> Generating Ed25519 keypair (${KEY_FILE} 0400, ${PUB_FILE} 0644)..."
  umask 077
  if command -v node >/dev/null 2>&1; then
    node -e '
      const { generateKeyPairSync } = require("node:crypto");
      const { writeFileSync } = require("node:fs");
      const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      });
      writeFileSync(process.argv[1], privateKey, { mode: 0o400 });
      writeFileSync(process.argv[2], publicKey, { mode: 0o644 });
    ' "${KEY_FILE}" "${PUB_FILE}"
  else
    openssl genpkey -algorithm ED25519 -out "${KEY_FILE}"
    openssl pkey -in "${KEY_FILE}" -pubout -out "${PUB_FILE}"
  fi
elif [ ! -f "${PUB_FILE}" ]; then
  openssl pkey -in "${KEY_FILE}" -pubout -out "${PUB_FILE}"
fi

chown "${BROKER_USER}:${ROOT_GROUP}" "${KEY_FILE}"
chmod 0400 "${KEY_FILE}"
chown "root:${ROOT_GROUP}" "${PUB_FILE}"
chmod 0644 "${PUB_FILE}"

LEASES_FILE="${STATE_DIR}/leases.json"
if [ ! -f "${LEASES_FILE}" ]; then
  echo "==> Initializing Ed25519-signed ${LEASES_FILE} (mode 0644)..."
  SIG="$(node -e '
    const { createPrivateKey, sign } = require("node:crypto");
    const { readFileSync } = require("node:fs");
    const priv = createPrivateKey(readFileSync(process.argv[1], "utf8"));
    process.stdout.write(sign(null, Buffer.from("[]", "utf8"), priv).toString("base64"));
  ' "${KEY_FILE}")"
  cat > "${LEASES_FILE}" <<EOF
{
  "version": 1,
  "algorithm": "ed25519",
  "leases": [],
  "signature": "${SIG}"
}
EOF
fi
chown "root:${ROOT_GROUP}" "${LEASES_FILE}"
chmod 0644 "${LEASES_FILE}"

KILL_FILE="${STATE_DIR}/KILL"
if [ "${ENGAGE_KILL}" = "true" ]; then
  echo "==> Engaging root-owned system kill switch at ${KILL_FILE} (mode 0644)..."
  cat > "${KILL_FILE}" <<EOF
{"killedAt":"$(date -u +"%Y-%m-%dT%H:%M:%SZ")","reason":"Root-owned system kill switch engaged during install"}
EOF
  chown "root:${ROOT_GROUP}" "${KILL_FILE}"
  chmod 0644 "${KILL_FILE}"
fi

echo ""
echo "==> Owner trust boundary ready:"
ls -la "${STATE_DIR}"
echo ""
echo "Next steps:"
echo "  1. Run AI coding agents under a separate unprivileged OS account (can read ${PUB_FILE} to verify leases, cannot read ${KEY_FILE} or modify ${STATE_DIR})."
echo "  2. Grant scoped Ed25519-signed leases interactively as the owner:"
echo "       sudo t3nokvm grant --target mac --cap protected-prompt --minutes 15"
echo "  3. Engage/disengage the root-owned system kill switch at any time:"
echo "       sudo sh -c 'echo \"{\\\"reason\\\":\\\"emergency stop\\\"}\" > ${KILL_FILE} && chmod 0644 ${KILL_FILE}'"
echo "       sudo rm -f ${KILL_FILE}"
