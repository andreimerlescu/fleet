# Hardened dual-profile SSH target containers for `fleet` E2E verification.
# Built and destroyed automatically by `make test-e2e` (`tests/scripts/run-e2e.sh`).
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS base

RUN apk add --no-cache openssh-server openssh-sftp-server sudo \
    && adduser -D -s /bin/sh fleetop \
    && sed -i 's/^fleetop:!:/fleetop:*:/' /etc/shadow \
    && mkdir -p /run/fleet-ssh /etc/ssh/host_keys /var/empty /home/fleetop /etc/sudoers.d \
    && chown root:root /run/fleet-ssh /etc/ssh/host_keys /var/empty /etc/sudoers.d \
    && chown fleetop:fleetop /home/fleetop \
    && chmod 0755 /run/fleet-ssh /var/empty /home/fleetop \
    && chmod 0700 /etc/ssh/host_keys

# Least-privilege NOPASSWD sudoers rule: allow ONLY /bin/date and /bin/ls for
# the non-root fleetop user. Any other sudo invocation (e.g. `sudo id`) MUST fail.
RUN printf '%s\n' \
    'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"' \
    'Defaults:fleetop !requiretty' \
    'fleetop ALL=(root) NOPASSWD: /bin/date, /bin/ls' \
    > /etc/sudoers.d/fleetop \
    && chmod 0440 /etc/sudoers.d/fleetop \
    && visudo -cf /etc/sudoers.d/fleetop

COPY tests/scripts/entrypoint.sh /usr/local/bin/fleet-e2e-entrypoint.sh
RUN chmod 0755 /usr/local/bin/fleet-e2e-entrypoint.sh

EXPOSE 2222
ENTRYPOINT ["/usr/local/bin/fleet-e2e-entrypoint.sh"]

# Profile A (minimal-cap): runs sshd without DAC_OVERRIDE or CHOWN.
FROM base AS minimal-cap
ARG ALLOW_TCP_FORWARDING=no
RUN printf '%s\n' \
    'Port 2222' \
    'ListenAddress 0.0.0.0' \
    'HostKey /etc/ssh/host_keys/ssh_host_ed25519_key' \
    'PermitRootLogin no' \
    'PasswordAuthentication no' \
    'KbdInteractiveAuthentication no' \
    'PubkeyAuthentication yes' \
    'AuthorizedKeysFile /run/fleet-ssh/authorized_keys' \
    'AllowUsers fleetop' \
    "AllowTcpForwarding ${ALLOW_TCP_FORWARDING}" \
    'X11Forwarding no' \
    'PermitTunnel no' \
    'GatewayPorts no' \
    'UseDNS no' \
    'PidFile /run/sshd.pid' \
    'Subsystem sftp internal-sftp' \
    'LogLevel INFO' \
    > /etc/ssh/sshd_config \
    && chmod 0644 /etc/ssh/sshd_config

# Bastion variant of Profile A enabling ProxyJump TCP forwarding.
FROM minimal-cap AS bastion
RUN sed -i 's/^AllowTcpForwarding .*/AllowTcpForwarding yes/' /etc/ssh/sshd_config

# Profile B (zero-cap): unprivileged fleetop sshd with cap_drop: ALL, 0 cap_add,
# no-new-privileges, read_only rootfs, and only /tmp tmpfs.
FROM base AS zero-cap
RUN printf '%s\n' \
    'Port 2222' \
    'ListenAddress 0.0.0.0' \
    'HostKey /tmp/fleet-zerocap/ssh_host_ed25519_key' \
    'PermitRootLogin no' \
    'PasswordAuthentication no' \
    'KbdInteractiveAuthentication no' \
    'PubkeyAuthentication yes' \
    'AuthorizedKeysFile /tmp/fleet-zerocap/authorized_keys' \
    'StrictModes no' \
    'AllowUsers fleetop' \
    'AllowTcpForwarding no' \
    'X11Forwarding no' \
    'PermitTunnel no' \
    'GatewayPorts no' \
    'UseDNS no' \
    'PidFile /tmp/fleet-zerocap/sshd.pid' \
    'Subsystem sftp internal-sftp' \
    'LogLevel INFO' \
    > /etc/ssh/sshd_config \
    && chmod 0644 /etc/ssh/sshd_config
USER fleetop
