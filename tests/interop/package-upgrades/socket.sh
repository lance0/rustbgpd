#!/usr/bin/env bash
# Use a fresh guest: exercise the group socket from the configuration reference.
set -euo pipefail
docker exec -i "${1:?systemd guest required}" bash -seu <<'GUEST'
cd /etc/rustbgpd
groupadd --system bgp-operators
useradd --system -g bgp-operators observer
printf 'd /run/rustbgpd-api 2750 rustbgpd bgp-operators -\n' >/etc/tmpfiles.d/rustbgpd-api.conf
systemd-tmpfiles --create /etc/tmpfiles.d/rustbgpd-api.conf
cat >>config.toml <<'TOML'
[global.telemetry.grpc_uds]
path = "/run/rustbgpd-api/grpc.sock"
mode = 0o660
principal = "local-admin"
[security.grpc.roles]
"local-admin" = "operator"
TOML
export RUSTBGPD_ADDR=unix:///run/rustbgpd-api/grpc.sock
runuser -u rustbgpd -- rustbgpd --check --strict /etc/rustbgpd/config.toml
if systemctl start rustbgpd; then exit 1; fi
systemctl stop rustbgpd
journalctl -u rustbgpd --no-pager | grep 'Read-only file system'
for rc in 2 0; do
    for mode in live pre; do
        args=(); if [[ $mode == pre ]]; then args=(--pre-upgrade /etc/rustbgpd/config.toml); fi
        status=0; rbgp doctor --output "/tmp/$mode-$rc.tar.gz" "${args[@]}" || status=$?
        test "$status" = "$rc"
    done
    if [[ $rc == 2 ]]; then
        mkdir -p /etc/systemd/system/rustbgpd.service.d
        printf '[Service]\nReadWritePaths=/run/rustbgpd-api\n' >/etc/systemd/system/rustbgpd.service.d/api.conf
        systemctl daemon-reload; systemctl start rustbgpd
    fi
done
test "$(stat -c %a:%G /run/rustbgpd-api/grpc.sock)" = 660:bgp-operators
runuser -u observer -- rbgp -s "$RUSTBGPD_ADDR" health
GUEST
