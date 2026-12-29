#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

SECRETS_DIR="./secrets"
PASSWORD_FILE="${SECRETS_DIR}/ssh_password"
HASH_GENERATOR=
COMPOSE_FILE_NAME=docker-compose.yaml

if command -v mkpasswd >/dev/null 2>&1; then
    HASH_TEST=$(printf '%s' 'validation' | mkpasswd --method=yescrypt --stdin 2>/dev/null || true)
fi

case "${HASH_TEST:-}" in
    '$y$'*) HASH_GENERATOR=host ;;
    *)
        if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
            HASH_GENERATOR=compose
        else
            echo "A yescrypt-capable mkpasswd or Docker Compose v2 is required." >&2
            exit 1
        fi
        ;;
esac
unset HASH_TEST

hash_password() {
    if [ "$HASH_GENERATOR" = host ]; then
        printf '%s' "$PASSWORD" | mkpasswd --method=yescrypt --stdin
    else
        if [ ! -e "$COMPOSE_FILE_NAME" ]; then

           echo "File $COMPOSE_FILE_NAME does not exist. Can not create password secret!" >&2
           return 1
        else
           printf '%s' "$PASSWORD" | docker compose --progress quiet -f "$COMPOSE_FILE_NAME" run --rm --no-deps -T --build \
            --entrypoint mkpasswd crowdsec-ssh --method=yescrypt --stdin
        fi
    fi
}

mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

printf "Enter SSH password: "
stty -echo
IFS= read -r PASSWORD
stty echo
printf "\n"

if [ -z "$PASSWORD" ]; then
    echo "Password cannot be empty."
    exit 1
fi

HASH=$(hash_password)
case "$HASH" in
    '$y$'*) ;;
    *) echo "Failed to create a yescrypt password hash." >&2; exit 1 ;;
esac

unset PASSWORD

printf '%s\n' "$HASH" > "$PASSWORD_FILE"
chmod 600 "$PASSWORD_FILE"

echo "Password hash saved to $PASSWORD_FILE"
unset HASH