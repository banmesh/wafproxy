#!/usr/bin/env bash
set -Eeuo pipefail

: "${PUID:=1000}"
: "${PGID:=1000}"
: "${USER_NAME:=admin}"
: "${TZ:=Europe/Vienna}"
: "${SSH_PORT:=2222}"
: "${SSH_ALLOW_PASSWORD:=false}"
: "${SSH_PASSWORD_FILE:=/run/secrets/ssh_password}"
: "${SSH_PQ_ONLY:=true}"
: "${CROWDSEC_CONTAINER:=crowdsec}"

CONFIG_DIR=/config
SSH_DIR="${CONFIG_DIR}/ssh"
AUTHORIZED_KEYS="${CONFIG_DIR}/authorized_keys"
HOME_DIR="/home/${USER_NAME}"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

case "${SSH_ALLOW_PASSWORD,,}" in
    true|false) ;;
    *) fail "SSH_ALLOW_PASSWORD must be true or false" ;;
esac

case "${SSH_PQ_ONLY,,}" in
    true|false) ;;
    *) fail "SSH_PQ_ONLY must be true or false" ;;
esac

[[ "${PUID}" =~ ^[0-9]+$ ]] || fail "PUID must be numeric"
[[ "${PGID}" =~ ^[0-9]+$ ]] || fail "PGID must be numeric"
[[ "${SSH_PORT}" =~ ^[0-9]+$ ]] || fail "SSH_PORT must be numeric"
(( SSH_PORT >= 1 && SSH_PORT <= 65535 )) || fail "SSH_PORT must be between 1 and 65535"
[[ "${USER_NAME}" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]] || fail "USER_NAME is not a valid Unix username"

echo "Starting Debian SSH administration container..."

ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime
printf '%s\n' "${TZ}" > /etc/timezone

mkdir -p "${CONFIG_DIR}" "${SSH_DIR}" /run/sshd

# Create or reuse the requested primary group.
PRIMARY_GROUP="$(awk -F: -v gid="${PGID}" '$3 == gid {print $1; exit}' /etc/group)"
if [[ -z "${PRIMARY_GROUP}" ]]; then
    PRIMARY_GROUP="sshuser"
    if getent group "${PRIMARY_GROUP}" >/dev/null 2>&1; then
        PRIMARY_GROUP="sshuser${PGID}"
    fi
    groupadd --gid "${PGID}" "${PRIMARY_GROUP}"
fi

# Create the SSH account if it does not already exist.
if ! id "${USER_NAME}" >/dev/null 2>&1; then
    useradd --no-create-home --uid "${PUID}" --gid "${PRIMARY_GROUP}" --shell /bin/bash --home-dir "${HOME_DIR}" "${USER_NAME}"
fi

# Ensure the account has the intended shell and home directory.
mkdir -p "${HOME_DIR}"
chown "${USER_NAME}:${PRIMARY_GROUP}" "${HOME_DIR}"
usermod -s /bin/bash -d "${HOME_DIR}" "${USER_NAME}"

# Grant access to the mounted Docker socket through its numeric group ID.
if [[ -S /var/run/docker.sock ]]; then
    DOCKER_GID="$(stat -c '%g' /var/run/docker.sock)"
    DOCKER_GROUP="$(awk -F: -v gid="${DOCKER_GID}" '$3 == gid {print $1; exit}' /etc/group)"

    if [[ -z "${DOCKER_GROUP}" ]]; then
        DOCKER_GROUP="dockersock"
        if getent group "${DOCKER_GROUP}" >/dev/null 2>&1; then
            DOCKER_GROUP="dockersock${DOCKER_GID}"
        fi
        groupadd --gid "${DOCKER_GID}" "${DOCKER_GROUP}"
    fi

    if [[ "${DOCKER_GROUP}" != "${PRIMARY_GROUP}" ]]; then
        usermod --append --groups "${DOCKER_GROUP}" "${USER_NAME}" 2>/dev/null || true
    fi
    echo "Docker socket detected (GID ${DOCKER_GID})."
else
    echo "WARNING: Docker socket not found at /var/run/docker.sock."
fi

# Keep /config and SSH host keys root-owned. The account only needs read access
# to authorized_keys; manage that file from the Docker host with scripts/add-key.sh.
chown root:root "${CONFIG_DIR}" "${SSH_DIR}"
chmod 700 "${CONFIG_DIR}" "${SSH_DIR}"
touch "${AUTHORIZED_KEYS}"
chown root:root "${AUTHORIZED_KEYS}"
chmod 600 "${AUTHORIZED_KEYS}"

# Persistent server identity.
if [[ ! -s "${SSH_DIR}/ssh_host_ed25519_key" ]]; then
    ssh-keygen -q -t ed25519 -N '' -f "${SSH_DIR}/ssh_host_ed25519_key"
fi
chmod 600 "${SSH_DIR}/ssh_host_ed25519_key"
chmod 644 "${SSH_DIR}/ssh_host_ed25519_key.pub"

# Password is optional; the file contains a yescrypt hash, not a plaintext password.
if [[ "${SSH_ALLOW_PASSWORD,,}" == "true" ]]; then
    PASSWORD_AUTH=yes
    [[ -r "${SSH_PASSWORD_FILE}" ]] || fail "Password authentication is enabled but ${SSH_PASSWORD_FILE} is not readable."
    [[ -s "${SSH_PASSWORD_FILE}" ]] || fail "Password file is empty."
    PASSWORD_HASH="$(cat "${SSH_PASSWORD_FILE}")"
    [[ -n "${PASSWORD_HASH}" ]] || fail "Password file contains an empty hash."
    [[ "${PASSWORD_HASH}" != *$'\n'* ]] || fail "Password hash must be a single line."
    [[ "${PASSWORD_HASH}" == '$y$'* ]] || fail "Password file must contain a yescrypt hash."
    usermod -p "${PASSWORD_HASH}" "${USER_NAME}"
    unset PASSWORD_HASH
    PASSWORD_AUTH=yes
else
    PASSWORD_AUTH=no
    passwd -l "${USER_NAME}" >/dev/null 2>&1 || true
fi

# SSH daemon configuration.
cat > /etc/ssh/sshd_config <<EOF
Port ${SSH_PORT}
AddressFamily any
HostKey ${SSH_DIR}/ssh_host_ed25519_key

PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication ${PASSWORD_AUTH}
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AuthenticationMethods publickey
EOF

# If password login is explicitly enabled, allow either a key or a password.
if [[ "${SSH_ALLOW_PASSWORD,,}" == "true" ]]; then
    sed -i '/^AuthenticationMethods /d' /etc/ssh/sshd_config
fi

cat >> /etc/ssh/sshd_config <<EOF
AuthorizedKeysFile ${AUTHORIZED_KEYS}
AllowUsers ${USER_NAME}
StrictModes yes
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitTunnel no
GatewayPorts no
PermitUserEnvironment no
PrintMotd no
Subsystem sftp internal-sftp
EOF

# Strict hybrid post-quantum KEX. This requires a client supporting ML-KEM-768.
if [[ "${SSH_PQ_ONLY,,}" == "true" ]]; then
    cat >> /etc/ssh/sshd_config <<'EOF'

# Require hybrid post-quantum key exchange.
KexAlgorithms mlkem768x25519-sha256
EOF
fi

# User shell conveniences.
cat > "${HOME_DIR}/.bashrc" <<EOF
export TERM=\${TERM:-xterm-256color}

# Docker
alias d='docker'
alias dps='docker ps'
alias dpsa='docker ps -a'
alias dcompose='docker compose'
alias dlogs='docker logs -f'
alias dexec='docker exec -it'

# CrowdSec (executes cscli inside the existing CrowdSec container)
alias cscli='docker exec -it ${CROWDSEC_CONTAINER} cscli'
alias csmetrics='docker exec ${CROWDSEC_CONTAINER} cscli metrics'
alias csalerts='docker exec ${CROWDSEC_CONTAINER} cscli alerts list'
alias csdecisions='docker exec ${CROWDSEC_CONTAINER} cscli decisions list'
alias cshub='docker exec ${CROWDSEC_CONTAINER} cscli hub list'
alias csscenarios='docker exec ${CROWDSEC_CONTAINER} cscli scenarios list'
alias csparsers='docker exec ${CROWDSEC_CONTAINER} cscli parsers list'
alias cslogs='docker logs -f ${CROWDSEC_CONTAINER}'
EOF

cat > "${HOME_DIR}/.profile" <<'EOF'
if [ -f "$HOME/.bashrc" ]; then
    . "$HOME/.bashrc"
fi
EOF

chown "${USER_NAME}:${PRIMARY_GROUP}" "${HOME_DIR}/.bashrc" "${HOME_DIR}/.profile"
chmod 644 "${HOME_DIR}/.bashrc" "${HOME_DIR}/.profile"

# Validate config and make sure the required key-exchange algorithm exists.
if [[ "${SSH_PQ_ONLY,,}" == "true" ]]; then
    ssh -Q kex | grep -Fxq 'mlkem768x25519-sha256' \
        || fail "Installed OpenSSH does not support mlkem768x25519-sha256. Use a newer OpenSSH package or set SSH_PQ_ONLY=false."
fi

/usr/sbin/sshd -t

echo "SSH administration ready."
echo "User: ${USER_NAME}"
echo "Port: ${SSH_PORT}"
echo "Password authentication: ${PASSWORD_AUTH}"
echo "Strict post-quantum KEX only: ${SSH_PQ_ONLY}"
echo "CrowdSec container alias target: ${CROWDSEC_CONTAINER}"

exec /usr/sbin/sshd -D -e
