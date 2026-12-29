#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")/.."

if [[ -f .env ]]; then
    set -a
    source .env
    set +a
else
    echo "ERROR: .env not found"
    exit 1
fi

mkdir -p "$CONFIG_PATH"
touch "$CONFIG_PATH/authorized_keys"

chmod 700 "$CONFIG_PATH"
chmod 600 "$CONFIG_PATH/authorized_keys"

echo "OpenSSH configuration initialized."
echo "Config directory: $CONFIG_PATH"
echo "Authorized keys: $CONFIG_PATH/authorized_keys"