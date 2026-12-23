#!/bin/sh
set -eu

PUBKEY_SRC="/run/secrets/fleet_authorized_key.pub"

if [ ! -s "${PUBKEY_SRC}" ]; then
  echo "fatal: ephemeral SSH public key not mounted at ${PUBKEY_SRC}" >&2
  exit 1
fi

if [ "$(id -u)" -eq 0 ]; then
  # Profile A (minimal-cap / bastion): write authorized_keys as root:root mode
  # 0644 inside /run/fleet-ssh with zero runtime chown calls so CHOWN stays dropped.
  AUTH_DIR="/run/fleet-ssh"
  AUTH_FILE="${AUTH_DIR}/authorized_keys"
  HOST_KEY="/etc/ssh/host_keys/ssh_host_ed25519_key"

  mkdir -p "${AUTH_DIR}" /etc/ssh/host_keys /run/sshd
  chmod 0755 "${AUTH_DIR}" /run/sshd
  chmod 0700 /etc/ssh/host_keys

  cp "${PUBKEY_SRC}" "${AUTH_FILE}"
  chmod 0644 "${AUTH_FILE}"

  if [ ! -f "${HOST_KEY}" ]; then
    ssh-keygen -q -t ed25519 -N "" -f "${HOST_KEY}"
  fi
else
  # Profile B (zero-cap): unprivileged fleetop user owns /tmp/fleet-zerocap
  # natively with zero chown calls.
  RUNTIME_DIR="/tmp/fleet-zerocap"
  AUTH_FILE="${RUNTIME_DIR}/authorized_keys"
  HOST_KEY="${RUNTIME_DIR}/ssh_host_ed25519_key"

  mkdir -p "${RUNTIME_DIR}"
  chmod 0700 "${RUNTIME_DIR}"

  cp "${PUBKEY_SRC}" "${AUTH_FILE}"
  chmod 0600 "${AUTH_FILE}"

  if [ ! -f "${HOST_KEY}" ]; then
    ssh-keygen -q -t ed25519 -N "" -f "${HOST_KEY}"
  fi
fi

exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
