#!/usr/bin/env bash
set -euo pipefail
case ${1:-debian12} in
    debian12) from=debian:12;;
    debian13) from=debian:trixie;;
    ubuntu) from=ubuntu:24.04;;
    fedora) from=fedora:latest;;
    rocky) from=rockylinux:9;;
    suse) from=opensuse/leap:15.6;;
    *) exit 2;;
esac
case $from in
    fedora*|rocky*) cmd='dnf -y install systemd iproute procps-ng shadow-utils cpio util-linux && dnf clean all';;
    opensuse*) cmd='zypper --non-interactive install systemd iproute2 procps shadow cpio util-linux';;
    *) cmd='apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv iproute2 curl procps dbus && apt-get clean';;
esac
printf 'FROM %s\nRUN %s\nENV container=docker\nCMD ["/sbin/init"]\n' "$from" "$cmd" |
    docker build -t "${IMAGE_PREFIX:-package-upgrades}-${1:-debian12}" -
