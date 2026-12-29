#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")/.."

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 /path/to/public-key.pub"
    exit 1
fi

KEY_FILE="$1"
AUTHORIZED_KEYS="config/authorized_keys"

[[ -f "${KEY_FILE}" ]] || { echo "ERROR: Public key file not found: ${KEY_FILE}"; exit 1; }

# Accept common OpenSSH public-key formats.
grep -Eq '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com) ' "${KEY_FILE}" \
    || { echo "ERROR: Unsupported or invalid OpenSSH public key."; exit 1; }

mkdir -p config
touch "${AUTHORIZED_KEYS}"
chmod 600 "${AUTHORIZED_KEYS}"

KEY="$(awk 'NF >= 2 {print $1 " " $2; exit}' "${KEY_FILE}")"

if grep -Fqx "${KEY}" "${AUTHORIZED_KEYS}"; then
    echo "Key already exists."
    exit 0
fi

cat "${KEY_FILE}" >> "${AUTHORIZED_KEYS}"
chmod 600 "${AUTHORIZED_KEYS}"

echo "Public key added. Restart the service if it is already running:"
echo "  docker compose restart"
