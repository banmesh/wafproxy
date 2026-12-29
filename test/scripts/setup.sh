#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")/.."

if [[ ! -f .env ]]; then
    echo "ERROR: .env is missing."
    exit 1
fi

mkdir -p sshd_config/ssh secrets
touch sshd_config/authorized_keys
chmod 700 sshd_config sshd_config/ssh secrets
chmod 600 sshd_config/authorized_keys

echo "Building and starting CrowdSec SSH administration container..."
docker compose up -d --build

echo
docker compose ps
echo
echo "Add a public key with:"
echo "  ./scripts/add-key.sh ~/.ssh/id_ed25519.pub"
