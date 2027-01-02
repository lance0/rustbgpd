#!/usr/bin/env python3
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_release_install_contract as contract

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ".github/workflows/release.yml"
WORKFLOW = ".github/workflows/release-install-contract.yml"
CHECK = '"$tree/usr/bin/rustbgpd" --check "$tree/etc/rustbgpd/config.toml"'
RPM_EXTRACT = "cpio --quiet -id --no-absolute-filenames --directory=extracted/rpm"
EXE_LOOP = "for exe in rustbgpd rbgp rs-config-render birdwatcher-adapter; do"
IMAGE_RUN = "run: docker run --rm --entrypoint birdwatcher-adapter"
SYSTEMD_VERIFY = "systemd-analyze verify examples/systemd/rustbgpd-container.service"
UNIT_ASSERT = 'grep -qxF "$directive" "$unit"'
TEMPLATE_EXEC_ASSERT = "grep -qxF 'ExecStart=/usr/bin/rustbgpd --runtime-state-dir /var/lib/rustbgpd/%i /var/lib/rustbgpd/%i/activation/current/config.toml' \"$template\""
TEMPLATE_STOP_POST_ASSERT = "grep -qxF 'ExecStopPost=-/usr/bin/rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd/%i' \"$template\""
STATUS_GUARD = "from scripts.check_release_install_contract import check_systemd_core_isolation, check_systemd_template, systemd_assignments, systemd_status_is_70"
MONITORING_MAPPING = "native monitoring mappings"
GREP_ASSERT = 'if ! grep -qxF "$f" <<<"$entries"; then'
TAR_SIZE_ASSERT = (
    'if [ "$(tar -xOzf "dist/rustbgpd-${SUFFIX}.tar.gz" "$f" | wc -c)" -eq 0 ]; then'
)
INPUTS = (
    WORKFLOW,
    RELEASE,
    contract.INSTALLER,
    contract.NEEDRESTART_CONF,
    "packaging/nfpm.yaml",
    *(f"packaging/{kind}.sh" for kind in contract.PACKAGE_SCRIPTS),
    contract.LIFECYCLE_CHECK,
    "scripts/build-packages.sh",
    "docs/grafana/rustbgpd-overview.json",
    "docs/grafana/rustbgpd-evpn.json",
    "examples/prometheus/rustbgpd-alerts.yml",
    "examples/prometheus/rustbgpd-alerts_test.yml",
    "examples/systemd/rustbgpd-container.service",
    "Dockerfile",
    "docs/how-to/deployment.md",
    contract.SYSTEMD_UNIT,
    contract.SYSTEMD_TEMPLATE,
    contract.SYSTEMD_CONTAINER_UNIT,
    contract.OPENRC_SERVICE,
    *(f"examples/systemd/{name}" for name in contract.DROP_INS),
    contract.COMPOSE_FILE,
    contract.LICENSE_MAP,
    *(source for source, _, _ in contract.PACKAGED_FILES),
)
MUTATIONS = (
    (
        "packaging/nfpm.yaml",
        "  - src: packaging/needrestart.conf\n"
        "    dst: /etc/needrestart/conf.d/rustbgpd.conf\n"
        "    type: config|noreplace\n"
        "    packager: deb\n"
        "    file_info:\n"
        "      mode: 0644",
        "  - src: packaging/needrestart.conf\n"
        "    dst: /etc/needrestart/conf.d/rustbgpd.conf\n"
        "    type: config|noreplace\n"
        "    file_info:\n"
        "      mode: 0644",
        "native needrestart config",
    ),
    (
        "packaging/nfpm.yaml",
        "    dst: /etc/needrestart/conf.d/rustbgpd.conf\n"
        "    type: config|noreplace\n"
        "    packager: deb\n",
        "    dst: /etc/needrestart/conf.d/rustbgpd.conf\n"
        "    type: config\n"
        "    packager: deb\n",
        "native needrestart config",
    ),
    (
        contract.NEEDRESTART_CONF,
        "$nrconf{override_rc}->{qr(^rustbgpd@.+\\.service$)} = 0;\n",
        "",
        "needrestart config missing unit exemption",
    ),
    (
        contract.NEEDRESTART_CONF,
        "$nrconf{override_rc}->{qr(^rustbgpd\\.service$)} = 0;",
        "$nrconf{override_rc} = { qr(^rustbgpd\\.service$) => 0 };",
        "needrestart config must add entries",
    ),
    (
        WORKFLOW,
        "test ! -e extracted/rpm/etc/needrestart/conf.d/rustbgpd.conf",
        "test -e extracted/rpm/etc/needrestart/conf.d/rustbgpd.conf",
        "real native package assertions",
    ),
    (
        WORKFLOW,
        "dpkg-deb -I \"$deb\" conffiles | grep -qxF '/etc/needrestart/conf.d/rustbgpd.conf'",
        "true",
        "real native package assertions",
    ),
    (
        "packaging/nfpm.yaml",
        "contents:\n",
        "contents:\n  - src: examples/systemd/rustbgpd-unnumbered.conf\n"
        "    dst: /etc/systemd/system/rustbgpd.service.d/rustbgpd-unnumbered.conf\n",
        "native systemd example must ship only as an example",
    ),
    (
        WORKFLOW,
        "libc6 (>= 2.31)",
        "libc6 (>= 2.28)",
        "real native package assertions",
    ),
    (
        WORKFLOW,
        'rpm -qpR "$rpm"',
        'echo rpm -qpR "$rpm"',
        "real native package assertions",
    ),
    (
        "packaging/nfpm.yaml",
        "  - src: examples/systemd/rustbgpd-container.service\n"
        "    dst: /usr/share/doc/rustbgpd/examples/rustbgpd-container.service",
        "  - src: omitted-container-unit\n"
        "    dst: /usr/share/doc/rustbgpd/examples/rustbgpd-container.service",
        "native systemd example must ship only as an example",
    ),
    (
        WORKFLOW,
        "usr/share/doc/rustbgpd/examples/rustbgpd-unnumbered.conf",
        "usr/share/doc/rustbgpd/examples/other.conf",
        "real native package assertions",
    ),
    (
        "scripts/build-packages.sh",
        "for unit in rustbgpd.service 'rustbgpd@.service'; do",
        "for unit in rustbgpd.service; do",
        "native systemd staging",
    ),
    (
        "scripts/build-packages.sh",
        "sed -e 's|^ExecStart=/usr/local/bin/rustbgpd |ExecStart=/usr/bin/rustbgpd |' \\",
        "sed -e 's|/usr/local/bin|/usr/bin|g' \\",
        "native systemd staging",
    ),
    (
        "scripts/build-packages.sh",
        "-e 's|^ExecStopPost=-/usr/local/bin/rustbgpd |ExecStopPost=-/usr/bin/rustbgpd |' \\",
        "-e 's|^ExecStopPost=x|y|' \\",
        "native systemd staging",
    ),
    (
        contract.SYSTEMD_UNIT,
        "ExecStopPost=-/usr/local/bin/rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd",
        "ExecStopPost=/usr/local/bin/rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "ExecStart=/usr/local/bin/rustbgpd --runtime-state-dir /var/lib/rustbgpd /etc/rustbgpd/config.toml",
        "ExecStart=/usr/local/bin/rustbgpd /etc/rustbgpd/config.toml",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_TEMPLATE,
        "ExecStart=/usr/local/bin/rustbgpd --runtime-state-dir /var/lib/rustbgpd/%i /var/lib/rustbgpd/%i/activation/current/config.toml",
        "ExecStart=/usr/local/bin/rustbgpd /var/lib/rustbgpd/%i/activation/current/config.toml",
        "systemd template",
    ),
    (
        contract.SYSTEMD_TEMPLATE,
        "ExecStopPost=-/usr/local/bin/rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd/%i",
        "ExecStopPost=/usr/local/bin/rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd/%i",
        "systemd template",
    ),
    (
        contract.SYSTEMD_TEMPLATE,
        "ExecStopPost=-/usr/local/bin/rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd/%i\n",
        "",
        "systemd template",
    ),
    (
        "packaging/nfpm.yaml",
        "      mode: 0750\n      owner: rustbgpd\n      group: rustbgpd",
        "      mode: 0750\n      owner: root\n      group: rustbgpd",
        "native config directory",
    ),
    (
        "packaging/nfpm.yaml",
        "      mode: 0750\n      owner: rustbgpd\n      group: rustbgpd",
        "      mode: 0770\n      owner: rustbgpd\n      group: rustbgpd",
        "native config directory",
    ),
    (
        "packaging/nfpm.yaml",
        "  - dst: /usr/share/rustbgpd/proto\n    type: dir\n",
        "",
        "native packaged directories",
    ),
    (
        contract.SYSTEMD_TEMPLATE,
        "/var/lib/rustbgpd/%i/activation/current/config.toml",
        "/etc/rustbgpd/%i/config.toml",
        "systemd template",
    ),
    (
        contract.SYSTEMD_TEMPLATE,
        "StateDirectory=rustbgpd/%i rustbgpd/%i/activation",
        "StateDirectory=rustbgpd/%i",
        "systemd template",
    ),
    (
        contract.SYSTEMD_TEMPLATE,
        "ReadWritePaths=/var/lib/rustbgpd/%i",
        "ReadWritePaths=/var/lib/rustbgpd/%i /var/lib/rustbgpd/ixp-manager-host",
        "systemd template",
    ),
    (
        contract.SYSTEMD_TEMPLATE,
        "%i",
        "%I",
        "systemd template",
    ),
    (
        "packaging/nfpm.yaml",
        "  - src: ${PKGROOT}/lib/systemd/system/rustbgpd@.service\n    dst: /lib/systemd/system/rustbgpd@.service",
        "  - src: omitted-template\n    dst: /lib/systemd/system/omitted-template",
        "native systemd template mapping",
    ),
    (
        RELEASE,
        " examples/systemd/rustbgpd@.service",
        " examples/systemd/omitted-template.service",
        "tarball package commands",
    ),
    (
        RELEASE,
        "                   share/systemd/rustbgpd@.service \\\n",
        "",
        "tarball payload assertions",
    ),
    (
        WORKFLOW,
        "                        lib/systemd/system/rustbgpd@.service \\\n",
        "",
        "real native package assertions",
    ),
    (
        WORKFLOW,
        TEMPLATE_EXEC_ASSERT,
        "true # " + TEMPLATE_EXEC_ASSERT,
        "real native package assertions",
    ),
    (
        contract.LICENSE_MAP,
        '5.4. "Results" means any outcome obtained by computational analysis',
        '5.4. "Results" means an omitted agreement clause',
        "license map",
    ),
    (
        "packaging/nfpm.yaml",
        "  - src: LICENSES.md\n    dst: /usr/share/doc/rustbgpd/LICENSES.md",
        "  - src: omitted-license-map\n    dst: /usr/share/doc/rustbgpd/omitted",
        "native license mapping",
    ),
    (
        RELEASE,
        "                   share/openrc/rustbgpd \\\n",
        "",
        "tarball payload assertions",
    ),
    (
        RELEASE,
        "          install -Dm755 -t staging/share/openrc examples/openrc/rustbgpd\n",
        "",
        "tarball package commands",
    ),
    (
        RELEASE,
        "                   share/monitoring/rustbgpd-alerts_test.yml; do",
        "                   removed-alert-tests.yml; do\n          # share/monitoring/rustbgpd-alerts_test.yml; do",
        "tarball payload assertions",
    ),
    (
        "packaging/nfpm.yaml",
        "contents:\n",
        "contents:\n  - src: extra\n    dst: /usr/bin/extra\n",
        "native binary destinations",
    ),
    (
        WORKFLOW,
        'dpkg-deb -x "$deb" extracted/deb',
        'echo dpkg-deb -x "$deb" extracted/deb',
        "real native package assertions",
    ),
    (
        WORKFLOW,
        RPM_EXTRACT,
        "cpio --quiet -i --to-stdout",
        "real native package assertions",
    ),
    (
        WORKFLOW,
        EXE_LOOP,
        "for exe in rustbgpd rbgp rs-config-render; do",
        "real native package assertions",
    ),
    (
        WORKFLOW,
        CHECK,
        CHECK.replace('"$tree/etc', '"/etc'),
        "real native package assertions",
    ),
    (WORKFLOW, CHECK, "true\n            # " + CHECK, "real native package assertions"),
    (
        WORKFLOW,
        IMAGE_RUN,
        IMAGE_RUN.replace("birdwatcher-adapter", "rustbgpd"),
        "production image adapter assertion",
    ),
    (
        RELEASE,
        GREP_ASSERT,
        'if ! echo \'grep -qxF "$f" <<<"$entries"\'; then',
        "tarball active assertions",
    ),
    (
        RELEASE,
        TAR_SIZE_ASSERT,
        TAR_SIZE_ASSERT.replace("tar -xOzf", "echo 'tar -xOzf") + "'",
        "tarball active assertions",
    ),
    (
        RELEASE,
        "          - target: x86_64-unknown-linux-musl\n"
        "            suffix: linux-amd64-musl\n"
        "            runner: ubuntu-latest\n"
        "            packages: false\n",
        "",
        "release build matrix",
    ),
    (
        RELEASE,
        "          - target: aarch64-unknown-linux-musl\n"
        "            suffix: linux-arm64-musl\n"
        "            runner: ubuntu-24.04-arm\n"
        "            packages: false\n",
        "",
        "release build matrix",
    ),
    (
        RELEASE,
        "if readelf -d \"$path\" 2>/dev/null | grep -q '(NEEDED)'; then",
        "if false; then",
        "musl static binary assertions",
    ),
    (
        RELEASE,
        "sha256sum rustbgpd-${{ matrix.suffix }}.tar.gz \\\n"
        "              > checksums-${{ matrix.suffix }}.txt",
        "true",
        "per-arch checksum commands",
    ),
    (
        RELEASE,
        "cp packaging/install.sh artifacts/install.sh",
        "true",
        "installer release asset",
    ),
    (
        WORKFLOW,
        "      - packaging/install.sh",
        "      - packaging/removed-install.sh",
        "release install workflow must trigger for packaging/install.sh",
    ),
    (
        WORKFLOW,
        "      - packaging/preremove.sh",
        "      - packaging/removed-preremove.sh",
        "release install workflow must trigger for packaging/preremove.sh",
    ),
    (
        "packaging/nfpm.yaml",
        "  preremove: packaging/preremove.sh\n",
        "",
        "nfpm maintainer scripts: preremove",
    ),
    (
        WORKFLOW,
        'sudo scripts/check-package-lifecycle.sh "$old" "$new"',
        "true",
        "native package lifecycle",
    ),
    (
        contract.SYSTEMD_UNIT,
        "StartLimitIntervalSec=10min",
        "StartLimitIntervalSec=9min",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "Type=notify",
        "Type=simple",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "NotifyAccess=main",
        "NotifyAccess=all",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "WatchdogSec=5min",
        "WatchdogSec=4min",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "TimeoutStartSec=10min",
        "TimeoutStartSec=9min",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "TimeoutAbortSec=2min",
        "TimeoutAbortSec=32min",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_TEMPLATE,
        "TimeoutAbortSec=2min",
        "TimeoutAbortSec=32min",
        "systemd unit",
    ),
    (
        WORKFLOW,
        "TimeoutAbortSec=2min",
        "TimeoutAbortSec=32min",
        "real native package assertions",
    ),
    (WORKFLOW, "Type=notify", "Type=simple", "real native package assertions"),
    (
        WORKFLOW,
        "NotifyAccess=main",
        "NotifyAccess=all",
        "real native package assertions",
    ),
    (
        WORKFLOW,
        "WatchdogSec=5min",
        "WatchdogSec=4min",
        "real native package assertions",
    ),
    (
        WORKFLOW,
        "TimeoutStartSec=10min",
        "TimeoutStartSec=9min",
        "real native package assertions",
    ),
    (
        contract.SYSTEMD_UNIT,
        "TimeoutStopSec=32min",
        "TimeoutStopSec=31min",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nSuccessExitStatus=SOFTWARE",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nSuccessExitStatus=0x46",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nRestartPreventExitStatus=+70",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nRestartPreventExitStatus=0106",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nSuccessExitStatus=0b1000110",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nRestartPreventExitStatus=+0B1000110",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nSuccessExitStatus=\\\n 70",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nRestartPreventExitStatus=\\\n 0x46",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\n# ignored comment \\\nSuccessExitStatus=70",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_UNIT,
        "[Service]",
        "[Service]\nRestartPreventExitStatus=\\\n# ignored comment\n; ignored too\n 0x46",
        "systemd unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "After=docker.service network-online.target",
        "After=network-online.target",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "Requires=docker.service",
        "Requires=network-online.target",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "Wants=network-online.target",
        "Wants=docker.service",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "WantedBy=multi-user.target",
        "WantedBy=default.target",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "--network=host",
        "--network=bridge",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "--user=0:0",
        "--user=rustbgpd",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "target=/etc/rustbgpd,readonly",
        "target=/etc/rustbgpd",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "target=/var/lib/rustbgpd",
        "target=/tmp/rustbgpd",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "ExecStartPre=/usr/bin/test x${RUSTBGPD_IMAGE} != x\n",
        "",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "ExecStartPre=/usr/bin/test x${RUSTBGPD_IMAGE} != x",
        "ExecStartPre=/usr/bin/test -n ${RUSTBGPD_IMAGE}",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "EnvironmentFile=/etc/default/rustbgpd-container",
        "EnvironmentFile=-/etc/default/rustbgpd-container",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "EnvironmentFile=/etc/default/rustbgpd-container",
        "EnvironmentFile=/etc/rustbgpd/rustbgpd-container.env",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "  --cap-drop=ALL \\\n",
        "  --cap-drop=NET_RAW \\\n",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "  --cap-add=NET_BIND_SERVICE \\\n",
        "",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "  --entrypoint=/usr/bin/setpriv \\\n",
        "",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "--reuid=999 --regid=999 --clear-groups",
        "--regid=999 --clear-groups",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "--reuid=999 --regid=999 --clear-groups",
        "--reuid=999 --clear-groups",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "--reuid=999 --regid=999 --clear-groups",
        "--reuid=999 --regid=999",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "  ${RUSTBGPD_IMAGE} \\\n",
        "  ${RUSTBGPD_IMAGE_TAG} \\\n",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "ExecStartPre=-/usr/bin/timeout 60 /usr/bin/docker pull",
        "ExecStartPre=-/usr/bin/docker pull",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "ExecReload=/usr/bin/docker kill --signal=HUP rustbgpd",
        "ExecReload=/usr/bin/docker restart rustbgpd",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "ExecStop=-/usr/bin/docker stop -t 1920 rustbgpd",
        "ExecStop=-/usr/bin/docker stop --timeout=1920 rustbgpd",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "TimeoutStopSec=33min",
        "TimeoutStopSec=32min",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "TimeoutStartSec=2min",
        "TimeoutStartSec=90s",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "[Service]",
        "[Service]\nSuccessExitStatus=70",
        "systemd container unit",
    ),
    (
        contract.SYSTEMD_CONTAINER_UNIT,
        "[Service]",
        "[Service]\nRestartPreventExitStatus=SOFTWARE",
        "systemd container unit",
    ),
    (
        WORKFLOW,
        SYSTEMD_VERIFY,
        "true # " + SYSTEMD_VERIFY,
        "container systemd syntax verification",
    ),
    (
        "docs/how-to/deployment.md",
        "`--cap-add=NET_BIND_SERVICE` is **not sufficient**",
        "`--cap-add=NET_BIND_SERVICE` is sufficient",
        "container deployment docs",
    ),
    (
        "docs/how-to/deployment.md",
        "    --network=bridge \\\n",
        "    --network=bridge \\\n    --cap-add=NET_BIND_SERVICE \\\n",
        "container deployment docs",
    ),
    (
        "docs/how-to/deployment.md",
        "docker run --rm \\\n  --user=0:0 \\\n  --cap-drop=ALL \\\n",
        "sudo systemctl enable --now rustbgpd-container\ndocker run --rm \\\n  --user=0:0 \\\n  --cap-drop=ALL \\\n",
        "container deployment docs",
    ),
    (
        "docs/how-to/deployment.md",
        "--cap-add=SETUID \\\n",
        "",
        "container deployment docs",
    ),
    (
        "docs/how-to/deployment.md",
        "     --reuid=999 --regid=999 --clear-groups \\\n",
        "     --regid=999 --clear-groups \\\n",
        "container deployment docs",
    ),
    (
        "docs/how-to/deployment.md",
        "     --reuid=999 --regid=999 --clear-groups \\\n",
        "     --reuid=999 --clear-groups \\\n",
        "container deployment docs",
    ),
    (
        "docs/how-to/deployment.md",
        "     --reuid=999 --regid=999 --clear-groups \\\n",
        "     --reuid=999 --regid=999 \\\n",
        "container deployment docs",
    ),
    (
        "Dockerfile",
        "USER 999:999",
        "USER root",
        "container image contract",
    ),
    (
        "Dockerfile",
        "USER 999:999",
        "USER rustbgpd",
        "container image contract",
    ),
    (
        "Dockerfile",
        "--uid 999 --gid 999",
        "--user-group",
        "container image contract",
    ),
    (
        "Dockerfile",
        "CMD rbgp health --liveness",
        "CMD rbgp --json health | grep -q '\"healthy\": true' || exit 1",
        "container image contract",
    ),
    (
        "Dockerfile",
        "CMD rbgp health --liveness",
        "CMD rbgp health",
        "container image contract",
    ),
    (
        contract.COMPOSE_FILE,
        "stop_grace_period: 32m",
        "stop_grace_period: 31m",
        "docker compose",
    ),
    (
        contract.COMPOSE_FILE,
        "stop_grace_period: 32m",
        "restart: on-failure\n    stop_grace_period: 32m",
        "docker compose",
    ),
    (WORKFLOW, UNIT_ASSERT, "true # " + UNIT_ASSERT, "real native package assertions"),
    (
        WORKFLOW,
        STATUS_GUARD,
        "if false; then # " + STATUS_GUARD,
        "real native package assertions",
    ),
)


class ReleaseInstallContractTest(unittest.TestCase):
    def fixture(self) -> Path:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for relative in INPUTS:
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        return root

    def test_repository_contract(self) -> None:
        self.assertEqual(contract.check(ROOT), [])

    def test_inventoried_install_paths_match_both_unit_checks(self) -> None:
        inventory = json.loads((ROOT / "docs/reference/v1-stable-surface.json").read_text())
        paths = inventory["installation"]
        self.assertEqual(paths["unit"], Path(contract.SYSTEMD_UNIT).name)
        for channel in ("package", "tarball"):
            binary, state = paths[channel], paths["state"]
            unit = (
                f"[Service]\nExecStart={binary} --runtime-state-dir {state} {paths['config']}\n"
                f"ExecStopPost=-{binary} --release-core-isolation --runtime-state-dir {state}\n"
            )
            errors = []
            contract.check_systemd_core_isolation(errors, unit, packaged=channel == "package")
            self.assertEqual(errors, [])

    def test_openrc_service_runs_every_command_as_the_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            tool = Path(root, "start-stop-daemon")
            tool.write_text('#!/bin/sh\necho "name=${RC_SVCNAME-none}"\nprintf "%s\\n" "$@"\n')
            tool.chmod(0o755)
            service = (
                f". {shlex.quote(str(ROOT / contract.OPENRC_SERVICE))}\n"
                "ebegin() { :; }; eend() { return $1; }; ewarn() { echo WARN; }\n"
            )
            env = {
                "PATH": f"{root}:{os.environ['PATH']}",
                "RC_SVCNAME": "rustbgpd",
                "RUSTBGPD_BIN": "/opt/my bin/rustbgpd",
                "RUSTBGPD_CAPABILITIES": "^cap_net_raw",
            }

            def sh(script: str, **extra: str) -> list[str]:
                return subprocess.run(
                    ["sh", "-c", service + script], env=env | extra,
                    text=True, capture_output=True, check=True,
                ).stdout.splitlines()

            # No --pidfile: start-stop-daemon deletes the file that it names.
            identity = [
                "name=none", "--start", "--user", "rustbgpd:rustbgpd", "--capabilities", "^cap_net_raw",
                "--no-new-privs", "--umask", "0077", "--exec", "/opt/my bin/rustbgpd", "--",
            ]
            release = ["--release-core-isolation", "--runtime-state-dir", "/var/lib/rustbgpd"]
            check = ["--check", "--runtime-state-dir", "/var/lib/rustbgpd", "/etc/rustbgpd/config.toml"]
            self.assertEqual(sh("checkconfig"), [*identity, *check])
            self.assertEqual(sh("release"), [*identity, *release])
            self.assertEqual(sh("stop_post"), [*identity, *release])
            # supervise-daemon evaluates these as shell text, and logs to
            # /dev/null without a logger or a file.
            shown = 'eval "set -- $command"; echo "$#:$1"; echo "${output_logger-}"; echo "${error_logger-}"'
            logger = "logger -t rustbgpd -p daemon.info"
            self.assertEqual(sh(shown), ["1:/opt/my bin/rustbgpd", logger, logger])
            self.assertEqual(sh(shown, output_log="/var/log/out")[1:], ["", logger])

    def test_restart_notice_checks_each_running_units_state_and_socket(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            script = (ROOT / "packaging/postinstall.sh").read_text()
            script = script.replace("/run/systemd/system", root).replace("/etc/systemd/system", root)
            systemctl = base / "systemctl"
            systemctl.write_text("""#!/bin/sh
case $1 in
    daemon-reload) ;;
    list-units) printf '%s\\n' 'rustbgpd.service loaded active running' 'rustbgpd@rs1.service loaded active running' ;;
    show)
        if [ "$3" = User ]; then echo rustbgpd; exit; fi
        state=/var/lib/rustbgpd
        config=/etc/rustbgpd/config.toml
        if [ "$4" = rustbgpd@rs1.service ]; then
            state=$state/rs1
            config=$state/activation/current/config.toml
        fi
        echo "{ path=/usr/bin/rustbgpd ; argv[]=/usr/bin/rustbgpd --runtime-state-dir $state $config ; ignore_errors=no ; }" ;;
esac
""")
            systemctl.chmod(0o755)
            notice = subprocess.run(
                ["sh", "-c", script, "postinstall", "2"],
                env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"},
                text=True, capture_output=True, check=True,
            ).stdout
            for unit, state, config in (
                ("rustbgpd.service", "/var/lib/rustbgpd", "/etc/rustbgpd/config.toml"),
                ("rustbgpd@rs1.service", "/var/lib/rustbgpd/rs1", "/var/lib/rustbgpd/rs1/activation/current/config.toml"),
            ):
                self.assertIn(
                    f"    sudo -u rustbgpd /usr/bin/rustbgpd --check --strict --runtime-state-dir {state} {config}\n"
                    f"    systemctl restart {unit}\n"
                    f"    sudo -u rustbgpd /usr/bin/rbgp --addr unix://{state}/grpc.sock health\n",
                    notice,
                )
            self.assertIn("/usr/bin/rustbgpd --version", notice)

    def test_postinstall_warns_only_for_tarball_units(self) -> None:
        script = (ROOT / "packaging/postinstall.sh").read_text()
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        base = Path(root.name)
        etc = base / "etc/systemd/system"
        run = base / "run/systemd/system"
        bin_dir = base / "bin"
        etc.mkdir(parents=True)
        bin_dir.mkdir()
        marker = base / "systemctl-called"
        fake = bin_dir / "systemctl"
        fake.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
        fake.chmod(0o755)
        script = script.replace("/etc/systemd/system", str(etc))
        script = script.replace("/run/systemd/system", str(run))
        path = base / "postinstall.sh"
        path.write_text(script)

        def execute() -> str:
            return subprocess.run(
                ["sh", str(path), "abort-upgrade"],
                env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"},
                text=True,
                capture_output=True,
                check=True,
            ).stderr

        cases = {
            "nothing": {},
            "drop-in": {"rustbgpd.service.d/extra.conf": "ExecStart=/usr/bin/rustbgpd\n"},
            "edited": {"rustbgpd.service": "ExecStart=/usr/bin/rustbgpd /etc/rustbgpd/config.toml\n"},
            "tarball": {"rustbgpd.service": "ExecStart=/usr/local/bin/rustbgpd\n"},
            "spaces-dash": {
                "rustbgpd.service": "ExecStart = -/usr/local/bin/rustbgpd --config /etc/rustbgpd/config.toml\n"
            },
            "path-argument": {
                "rustbgpd.service": "ExecStart=/usr/bin/rustbgpd /usr/local/bin/rustbgpd.toml\n"
            },
            "wrapper": {"rustbgpd.service": "ExecStart=/usr/local/bin/rustbgpd-wrapper\n"},
            "reset-to-package": {
                "rustbgpd.service": "ExecStart=/usr/local/bin/rustbgpd\nExecStart=\nExecStart=/usr/bin/rustbgpd\n"
            },
            "reset-to-tarball": {
                "rustbgpd.service": "ExecStart=/usr/bin/rustbgpd\nExecStart=\nExecStart=/usr/local/bin/rustbgpd\n"
            },
            "template": {"rustbgpd@.service": "ExecStart=/usr/local/bin/rustbgpd %i\n"},
        }
        for name, files in cases.items():
            with self.subTest(name=name):
                for child in etc.iterdir():
                    if child.is_dir():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                for relative, content in files.items():
                    target = etc / relative
                    if not target.parent.is_dir():
                        target.parent.mkdir(parents=True)
                    target.write_text(content)
                stderr = execute()
                self.assertEqual(
                    "still starts /usr/local/bin/rustbgpd" in stderr,
                    name in ("tarball", "spaces-dash", "reset-to-tarball", "template"),
                    stderr,
                )
        # A masked unit is a link to /dev/null, not a regular file.
        for child in etc.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
        (etc / "rustbgpd.service").symlink_to("/dev/null")
        self.assertNotIn("still starts", execute())
        self.assertFalse(marker.exists(), "systemctl ran without a systemd system directory")

    def test_required_container_image_guard_is_empty_safe(self) -> None:
        unit = (ROOT / contract.SYSTEMD_CONTAINER_UNIT).read_text()
        guards = [
            value
            for section, key, value in contract.systemd_assignments(unit)
            if section == "Service"
            and key == "ExecStartPre"
            and value.startswith("/usr/bin/test ")
        ]
        self.assertEqual(guards, ["/usr/bin/test x${RUSTBGPD_IMAGE} != x"])
        for image in (None, ""):
            with self.subTest(image=image):
                expanded = guards[0].replace("${RUSTBGPD_IMAGE}", image or "")
                self.assertNotEqual(
                    subprocess.run(shlex.split(expanded), check=False).returncode,
                    0,
                )
        expanded = guards[0].replace(
            "${RUSTBGPD_IMAGE}", "ghcr.io/lance0/rustbgpd:0.67.0"
        )
        self.assertEqual(
            subprocess.run(shlex.split(expanded), check=False).returncode,
            0,
        )

    def test_host_network_container_rejects_every_publish_flag(self) -> None:
        unit = (ROOT / contract.SYSTEMD_CONTAINER_UNIT).read_text()
        message = (
            "systemd container unit: host networking must not carry bridge "
            "publish flags"
        )
        for flag in (
            "-p 179:179",
            "-p179:179",
            "-p=179:179",
            "-P ",
            "-P=true ",
            "-P=false ",
            "--publish 179:179",
            "--publish=179:179",
            "--publish-all ",
            "--publish-all=true ",
        ):
            with self.subTest(flag=flag):
                errors: list[str] = []
                mutated = unit.replace("--network=host", f"--network=host {flag}", 1)
                contract.check_systemd_container(errors, mutated)
                self.assertIn(message, errors)

    def test_container_publish_guard_ignores_non_docker_option_tokens(self) -> None:
        unit = (ROOT / contract.SYSTEMD_CONTAINER_UNIT).read_text()
        message = (
            "systemd container unit: host networking must not carry bridge "
            "publish flags"
        )
        mutations = (
            unit.replace(
                "ExecStartPre=/usr/bin/test x${RUSTBGPD_IMAGE} != x",
                "ExecStartPre=/usr/bin/test -p /run/docker.sock",
                1,
            ),
            unit.replace(
                "rustbgpd ${RUSTBGPD_CONFIG_FILE}",
                "rustbgpd ${RUSTBGPD_CONFIG_FILE} -profile",
                1,
            ),
        )
        for mutated in mutations:
            with self.subTest(mutated=mutated):
                errors: list[str] = []
                contract.check_systemd_container(errors, mutated)
                self.assertNotIn(message, errors)

    def test_destructive_mutations_fail(self) -> None:
        for relative, old, new, label in MUTATIONS:
            with self.subTest(old=old):
                root = self.fixture()
                path = root / relative
                text = path.read_text()
                self.assertIn(old, text)
                path.write_text(text.replace(old, new, 1))
                errors = contract.check(root)
                self.assertTrue(any(label in error for error in errors), errors)

    def test_every_tarball_payload_is_asserted(self) -> None:
        marker = "          for f in "
        for payload in (
            contract.BINARIES
            + contract.SYSTEMD
            + tuple(item[1] for item in contract.MONITORING)
            + tuple(item[1] for item in contract.PACKAGED_FILES)
        ):
            with self.subTest(payload=payload):
                root = self.fixture()
                path = root / RELEASE
                before, after = path.read_text().split(marker, 1)
                self.assertIn(payload, after)
                path.write_text(
                    before + marker + after.replace(payload, "removed-payload", 1)
                )
                self.assertTrue(
                    any(
                        "tarball payload assertions" in error
                        for error in contract.check(root)
                    )
                )

    def test_every_monitoring_source_is_packaged_and_mapped(self) -> None:
        for source, _, native in contract.MONITORING:
            for path, token, label in (
                (RELEASE, source, "tarball package commands"),
                ("packaging/nfpm.yaml", native, MONITORING_MAPPING),
            ):
                with self.subTest(path=path, token=token):
                    root = self.fixture()
                    target = root / path
                    target.write_text(
                        target.read_text().replace(token, "removed-monitoring", 1)
                    )
                    errors = contract.check(root)
                    self.assertTrue(any(label in error for error in errors))
                    if path == "packaging/nfpm.yaml":
                        self.assertTrue(
                            any(repr((source, native)) in error for error in errors),
                            errors,
                        )

    def test_every_packaged_file_is_in_archive_and_packages(self) -> None:
        for source, tar, native in contract.PACKAGED_FILES:
            for path, token, label in (
                (RELEASE, source, "tarball package commands"),
                (RELEASE, tar, "tarball payload assertions"),
                ("packaging/nfpm.yaml", native, "native packaged files mappings"),
                (WORKFLOW, native.lstrip("/"), "real native package assertions"),
            ):
                with self.subTest(path=path, token=token):
                    root = self.fixture()
                    target = root / path
                    text = target.read_text()
                    self.assertIn(token, text)
                    target.write_text(text.replace(token, "removed-packaged-file"))
                    errors = contract.check(root)
                    self.assertTrue(
                        any(label in error for error in errors),
                        errors,
                    )
            with self.subTest(missing_source=source):
                root = self.fixture()
                (root / source).unlink()
                errors = contract.check(root)
                self.assertTrue(
                    any(source in error for error in errors),
                    errors,
                )

    def test_every_native_binary_destination_is_exact(self) -> None:
        for binary in contract.BINARIES:
            with self.subTest(binary=binary):
                root = self.fixture()
                path = root / "packaging/nfpm.yaml"
                text = path.read_text().replace(
                    f"dst: /usr/bin/{binary}", "dst: /usr/bin/removed", 1
                )
                path.write_text(text)
                self.assertTrue(
                    any(
                        "native binary destinations" in error
                        for error in contract.check(root)
                    )
                )

    def test_systemd_directive_section_is_exact(self) -> None:
        root = self.fixture()
        path = root / contract.SYSTEMD_UNIT
        text = path.read_text()
        text = text.replace("StartLimitBurst=5\n", "", 1).replace(
            "[Service]\n", "[Service]\nStartLimitBurst=5\n", 1
        )
        path.write_text(text)
        self.assertTrue(any("systemd unit" in error for error in contract.check(root)))

    def test_systemd_exit_70_spellings_are_closed(self) -> None:
        for token in (
            "70",
            "+70",
            "0x46",
            "+0X46",
            "0b1000110",
            "+0B1000110",
            "0106",
            "+0106",
            "SOFTWARE",
            "+SOFTWARE",
        ):
            with self.subTest(token=token):
                self.assertTrue(contract.systemd_status_is_70(token))
        for token in ("69", "0x47", "0105", "EX_SOFTWARE", "SIGTERM"):
            with self.subTest(token=token):
                self.assertFalse(contract.systemd_status_is_70(token))

    def test_systemd_continuations_are_unfolded(self) -> None:
        text = (
            "[Service]\n"
            "# standalone ignored \\\n"
            "SuccessExitStatus=\\\n"
            "# continued comment ignored\n"
            "; another ignored comment \\\n"
            " +0x46\\\n"
            " 69\n"
        )
        self.assertEqual(
            contract.systemd_assignments(text),
            (("Service", "SuccessExitStatus", "+0x46 69"),),
        )

    def test_empty_monitoring_source_fails(self) -> None:
        for source, _, _ in contract.MONITORING:
            with self.subTest(source=source):
                root = self.fixture()
                (root / source).write_text("")
                self.assertTrue(
                    any("missing or empty" in error for error in contract.check(root))
                )

    def test_presentation_edits_do_not_gate_artifacts(self) -> None:
        root = self.fixture()
        path = root / WORKFLOW
        text = path.read_text()
        for old in (
            "- README.md",
            "- scripts/check_release_install_contract.py",
            "cargo test -p birdwatcher-adapter",
        ):
            text = text.replace(old, "removed-presentation")
        path.write_text(text)
        self.assertEqual(contract.check(root), [])

    def test_step_names_are_presentation(self) -> None:
        names = (
            (RELEASE, "Package binaries"),
            (RELEASE, "Assert tarball release payload is complete"),
            (WORKFLOW, "Assert real native package payloads"),
            (WORKFLOW, "Assert production image runs the adapter"),
        )
        for relative, name in names:
            with self.subTest(name=name):
                root = self.fixture()
                path = root / relative
                path.write_text(path.read_text().replace(name, "Renamed step", 1))
                self.assertEqual(contract.check(root), [])

    def test_duplicate_semantic_run_body_fails(self) -> None:
        root = self.fixture()
        path = root / WORKFLOW
        duplicate = f"\n      - name: Duplicate adapter assertion\n        {IMAGE_RUN} rustbgpd:release-install-contract --help\n"
        path.write_text(path.read_text() + duplicate)
        errors = contract.check(root)
        self.assertTrue(any("found 2" in error for error in errors), errors)

    def test_commands_from_separate_run_bodies_are_not_concatenated(self) -> None:
        root = self.fixture()
        path = root / RELEASE
        text = path.read_text().replace(TAR_SIZE_ASSERT, "if false; then", 1)
        decoy = "cat checksums-${{ matrix.suffix }}.txt"
        self.assertIn(decoy, text)
        text = text.replace(decoy, TAR_SIZE_ASSERT, 1)
        path.write_text(text)
        errors = contract.check(root)
        self.assertTrue(
            any("tarball active assertions" in error for error in errors), errors
        )

    def test_tarball_failure_branches_must_exit(self) -> None:
        marker = "          for f in "
        for index in range(2):
            for replacement in ("", "              true\n"):
                with self.subTest(branch=index, replacement=replacement):
                    root = self.fixture()
                    path = root / RELEASE
                    before, after = path.read_text().split(marker, 1)
                    lines = after.splitlines(keepends=True)
                    exits = [i for i, line in enumerate(lines) if line.strip() == "exit 1"]
                    lines[exits[index]] = replacement
                    path.write_text(before + marker + "".join(lines))
                    errors = contract.check(root)
                    self.assertTrue(
                        any("tarball active assertions" in error for error in errors),
                        errors,
                    )

    def test_guarded_lines_reject_failure_suppression(self) -> None:
        guarded = (
            (RELEASE, GREP_ASSERT),
            (RELEASE, TAR_SIZE_ASSERT),
            (WORKFLOW, 'test -n "$deb" && test -n "$rpm"'),
            (WORKFLOW, '|| { echo "missing or not executable: $tree/usr/bin/$exe" >&2; exit 1; }'),
            (WORKFLOW, 'test -s "$tree/$file" || { echo "missing or empty: $tree/$file" >&2; exit 1; }'),
            (WORKFLOW, UNIT_ASSERT),
            (WORKFLOW, TEMPLATE_EXEC_ASSERT),
            (WORKFLOW, TEMPLATE_STOP_POST_ASSERT),
            (WORKFLOW, "grep -qxF 'StateDirectory=rustbgpd/%i rustbgpd/%i/activation' \"$template\""),
            (WORKFLOW, "grep -qxF 'ReadWritePaths=/var/lib/rustbgpd/%i' \"$template\""),
            (WORKFLOW, "cmp packaging/needrestart.conf extracted/deb/etc/needrestart/conf.d/rustbgpd.conf"),
            (WORKFLOW, "dpkg-deb -I \"$deb\" conffiles | grep -qxF '/etc/needrestart/conf.d/rustbgpd.conf'"),
        )
        for relative, line in guarded:
            for suffix in (" || true", " || :"):
                with self.subTest(line=line, suffix=suffix):
                    root = self.fixture()
                    path = root / relative
                    text = path.read_text()
                    if line.endswith("; then"):
                        old, new = line, line.removesuffix("; then") + suffix + "; then"
                    else:
                        old, new = line + "\n", line + suffix + "\n"
                    self.assertIn(old, text)
                    path.write_text(text.replace(old, new, 1))
                    self.assertNotEqual(contract.check(root), [])

    def test_needrestart_snippet_matches_both_units_in_perl(self) -> None:
        perl = shutil.which("perl")
        self.assertIsNotNone(perl, "perl is required to verify needrestart.conf")
        snippet = ROOT / contract.NEEDRESTART_CONF
        script = textwrap.dedent(
            """\
            use strict;
            use warnings;
            our %nrconf = (override_rc => { qr(^bird) => 0 });
            my $fn = shift @ARGV;
            eval do { local(@ARGV, $/) = $fn; <> };
            die "eval failed: $@" if $@;
            sub match_override {
                my ($rc) = @_;
                for my $re (keys %{$nrconf{override_rc}}) {
                    return $nrconf{override_rc}->{$re} if $rc =~ /$re/;
                }
                return "none";
            }
            for my $rc (@ARGV) {
                print "$rc=", match_override($rc), "\\n";
            }
            """
        )
        units = (
            "bird.service",
            "rustbgpd.service",
            "rustbgpd@rs1-ipv4.service",
            "rustbgpd@ixp_v6.service",
            "rustbgpd@.service",
            "rustbgpd-container.service",
            "sshd.service",
        )
        result = subprocess.run(
            [perl, "-e", script, str(snippet), *units],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [
                "bird.service=0",
                "rustbgpd.service=0",
                "rustbgpd@rs1-ipv4.service=0",
                "rustbgpd@ixp_v6.service=0",
                "rustbgpd@.service=none",
                "rustbgpd-container.service=none",
                "sshd.service=none",
            ],
        )

    def test_every_read_input_triggers_the_workflow(self) -> None:
        monitoring = {source for source, _, _ in contract.MONITORING}
        for relative in (path for path in INPUTS if path not in monitoring):
            entry = f"      - {relative}\n"
            for occurrence in range(2):
                with self.subTest(path=relative, occurrence=occurrence):
                    root = self.fixture()
                    path = root / WORKFLOW
                    text = path.read_text()
                    self.assertEqual(text.count(entry), 2)
                    start = text.find(entry) if occurrence == 0 else text.rfind(entry)
                    commented = entry.replace("- ", "# - ", 1)
                    path.write_text(
                        text[:start] + commented + text[start + len(entry) :]
                    )
                    errors = contract.check(root)
                    self.assertIn(
                        f"release install workflow must trigger for {relative}", errors
                    )

    def test_scalar_valued_paths_key_is_not_a_filter(self) -> None:
        header = "    paths:\n"
        for occurrence in range(2):
            for value in ("|", ">-", "[]"):
                with self.subTest(occurrence=occurrence, value=value):
                    root = self.fixture()
                    path = root / WORKFLOW
                    text = path.read_text()
                    self.assertEqual(text.count(header), 2)
                    at = text.find(header) if occurrence == 0 else text.rfind(header)
                    path.write_text(
                        text[:at] + f"    paths: {value}\n" + text[at + len(header) :]
                    )
                    errors = contract.check(root)
                    self.assertIn(
                        "release install workflow must trigger for LICENSES.md", errors
                    )

    def test_duplicate_entry_does_not_cover_the_other_filter(self) -> None:
        monitoring = {source for source, _, _ in contract.MONITORING}
        for relative in (path for path in INPUTS if path not in monitoring):
            entry = f"      - {relative}\n"
            for keep in ("pull_request", "push"):
                with self.subTest(path=relative, keep=keep):
                    root = self.fixture()
                    path = root / WORKFLOW
                    text = path.read_text()
                    first, last = text.find(entry), text.rfind(entry)
                    self.assertNotEqual(first, last)
                    # Duplicate at the head of the kept list, away from the
                    # original entry, and drop the other filter's entry.
                    header = "    paths:\n"
                    if keep == "pull_request":
                        text = text[:last] + text[last + len(entry) :]
                        at = text.find(header) + len(header)
                    else:
                        text = text[:first] + text[first + len(entry) :]
                        at = text.rfind(header) + len(header)
                    text = text[:at] + entry + text[at:]
                    self.assertEqual(text.count(entry), 2)
                    path.write_text(text)
                    errors = contract.check(root)
                    self.assertIn(
                        f"release install workflow must trigger for {relative}", errors
                    )


class VerifiedInstallerTest(unittest.TestCase):
    """Exercise the released shell resolver against deterministic local assets."""

    tag = "v0.69.0"

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.assets = self.root / "assets"
        self.fakebin = self.root / "bin"
        self.assets.mkdir()
        self.fakebin.mkdir()
        self.curl_log = self.root / "curl.log"
        self.package_log = self.root / "package.log"
        self.os_release = self.root / "os-release"
        self.curl_log.touch()
        self.package_log.touch()
        self.set_os_release("debian", "12")
        self.create_assets()
        self.create_shims()

    def set_os_release(self, distribution: str, version: str) -> None:
        self.os_release.write_text(f"ID={distribution}\nVERSION_ID={version}\n")

    def write_program(self, name: str, body: str) -> None:
        path = self.fakebin / name
        path.write_text(textwrap.dedent(body))
        path.chmod(0o755)

    def sha256(self, path: Path) -> str:
        return subprocess.check_output(
            ["sha256sum", path.name], cwd=self.assets, text=True
        ).split()[0]

    def create_assets(self, version: str = "0.69.0") -> None:
        payload = self.root / "payload"
        (payload / "share").mkdir(parents=True, exist_ok=True)
        (payload / "rbgp").write_text("#!/bin/sh\necho rbgp\n")
        (payload / "rbgp").chmod(0o755)
        (payload / "share" / "release-note").write_text("verified payload\n")

        for suffix, deb_arch, rpm_arch in (
            ("linux-amd64", "amd64", "x86_64"),
            ("linux-arm64", "arm64", "aarch64"),
        ):
            tarball = f"rustbgpd-{suffix}.tar.gz"
            subprocess.run(
                ["tar", "-C", str(payload), "-czf", str(self.assets / tarball), "rbgp", "share"],
                check=True,
            )
            deb = f"rustbgpd_{version}_{deb_arch}.deb"
            rpm = f"rustbgpd-{version}-1.{rpm_arch}.rpm"
            (self.assets / deb).write_text(f"{deb}\n")
            (self.assets / rpm).write_text(f"{rpm}\n")
            manifest = "\n".join(
                (
                    f"{self.sha256(self.assets / tarball)}  {tarball}",
                    f"{self.sha256(self.assets / deb)}  ./{deb}",
                    f"{self.sha256(self.assets / rpm)}  ./{rpm}",
                )
            )
            (self.assets / f"checksums-{suffix}.txt").write_text(manifest + "\n")

    def create_shims(self) -> None:
        real_sed = shutil.which("sed")
        self.assertIsNotNone(real_sed)
        self.write_program(
            "sed",
            f"""\
            #!/bin/sh
            if [ "$#" -eq 3 ] && [ "$3" = /etc/os-release ]; then
                exec "{real_sed}" "$1" "$2" "$FAKE_OS_RELEASE"
            fi
            exec "{real_sed}" "$@"
            """,
        )
        self.write_program(
            "curl",
            """\
            #!/bin/sh
            set -eu
            out=''
            effective=false
            url=''
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -o) out=$2; shift 2 ;;
                    -w) effective=true; shift 2 ;;
                    *) url=$1; shift ;;
                esac
            done
            printf '%s\\n' "$url" >> "$FAKE_CURL_LOG"
            if [ "$url" = 'https://github.com/lance0/rustbgpd/releases/latest' ]; then
                [ "$effective" = true ] || exit 1
                printf '%s\\n' "${FAKE_LATEST_URL:-https://github.com/lance0/rustbgpd/releases/tag/v0.69.0}"
                exit 0
            fi
            asset=${url##*/}
            test -n "$out"
            cp "$FAKE_RELEASE_DIR/$asset" "$out"
            """,
        )
        self.write_program(
            "uname",
            """\
            #!/bin/sh
            case "$1" in
                -s) printf '%s\\n' "${FAKE_UNAME_S:-Linux}" ;;
                -m) printf '%s\\n' "${FAKE_UNAME_M:-x86_64}" ;;
                *) exit 2 ;;
            esac
            """,
        )
        self.write_program(
            "getconf",
            """\
            #!/bin/sh
            test "$1" = GNU_LIBC_VERSION
            printf '%s\\n' "${FAKE_GLIBC:-glibc 2.31}"
            """,
        )
        self.write_program(
            "sudo",
            """\
            #!/bin/sh
            exec "$@"
            """,
        )
        for manager in ("apt-get", "dnf"):
            self.write_program(
                manager,
                """\
                #!/bin/sh
                printf '%s %s\\n' "$(basename "$0")" "$*" >> "$FAKE_PACKAGE_LOG"
                """,
            )

    def run_installer(self, *args: str, **overrides: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{self.fakebin}:{env['PATH']}",
                "FAKE_RELEASE_DIR": str(self.assets),
                "FAKE_CURL_LOG": str(self.curl_log),
                "FAKE_PACKAGE_LOG": str(self.package_log),
                "FAKE_OS_RELEASE": str(self.os_release),
            }
        )
        env.update(overrides)
        return subprocess.run(
            ["sh", str(ROOT / contract.INSTALLER), *args],
            check=False,
            text=True,
            capture_output=True,
            env=env,
            cwd=self.root,
        )

    def test_latest_installs_the_verified_debian_amd64_deb(self) -> None:
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "apt-get install -y -o Dpkg::Options::=--force-confold ",
            self.package_log.read_text(),
        )
        self.assertIn("rustbgpd_0.69.0_amd64.deb", self.package_log.read_text())
        self.assertIn("releases/latest", self.curl_log.read_text())
        self.assertIn("releases/download/v0.69.0/", self.curl_log.read_text())

    def test_rhel_family_installs_the_verified_rpm(self) -> None:
        for distribution in ("rhel", "rocky", "almalinux"):
            with self.subTest(distribution=distribution):
                self.set_os_release(distribution, "9.4")
                self.curl_log.write_text("")
                self.package_log.write_text("")
                result = self.run_installer("--tag", self.tag)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    self.package_log.read_text().split()[0],
                    "dnf",
                )
                self.assertIn(
                    "rustbgpd-0.69.0-1.x86_64.rpm",
                    self.package_log.read_text(),
                )

    def test_explicit_tag_download_only_selects_arm64_package(self) -> None:
        destination = self.root / "download"
        result = self.run_installer(
            "--tag", self.tag, "--download-only", str(destination), FAKE_UNAME_M="aarch64"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            {path.name for path in destination.iterdir()},
            {"checksums-linux-arm64.txt", "rustbgpd_0.69.0_arm64.deb"},
        )
        self.assertNotIn("releases/latest", self.curl_log.read_text())
        self.assertEqual(self.package_log.read_text(), "")

    def test_prefix_extracts_the_verified_tarball_layout(self) -> None:
        prefix = self.root / "prefix"
        result = self.run_installer("--tag", self.tag, "--prefix", str(prefix))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((prefix / "rbgp").is_file())
        self.assertEqual((prefix / "share" / "release-note").read_text(), "verified payload\n")
        self.assertIn(f"Next: {prefix}/rbgp doctor", result.stdout)
        self.assertEqual(self.package_log.read_text(), "")

    def test_relative_directory_starting_with_dash_is_safe(self) -> None:
        prefix = self.run_installer("--tag", self.tag, "--prefix", "-prefix")
        self.assertEqual(prefix.returncode, 0, prefix.stderr)
        self.assertTrue((self.root / "-prefix" / "rbgp").is_file())

        download = self.run_installer(
            "--tag", self.tag, "--download-only", "-download"
        )
        self.assertEqual(download.returncode, 0, download.stderr)
        self.assertTrue((self.root / "-download" / "rustbgpd_0.69.0_amd64.deb").is_file())
        self.assertEqual(self.package_log.read_text(), "")

    def test_checksum_mismatch_stops_before_download_destination(self) -> None:
        (self.assets / "rustbgpd_0.69.0_amd64.deb").write_text("tampered\n")
        destination = self.root / "download"
        result = self.run_installer("--tag", self.tag, "--download-only", str(destination))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum mismatch", result.stderr)
        self.assertFalse(destination.exists())
        self.assertEqual(self.package_log.read_text(), "")

    def test_duplicate_checksum_row_stops_before_download_destination(self) -> None:
        manifest = self.assets / "checksums-linux-amd64.txt"
        manifest.write_text(manifest.read_text() + manifest.read_text().splitlines()[1] + "\n")
        destination = self.root / "download"
        result = self.run_installer("--tag", self.tag, "--download-only", str(destination))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exactly one digest", result.stderr)
        self.assertFalse(destination.exists())

    def test_unknown_architecture_stops_before_download(self) -> None:
        result = self.run_installer(FAKE_UNAME_M="ppc64le")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsupported architecture", result.stderr)
        self.assertEqual(self.curl_log.read_text(), "")

    def test_non_glibc_or_old_glibc_stops_before_download(self) -> None:
        for glibc in ("musl 1.2", "glibc 2.30", "glibc .31", "glibc 3."):
            with self.subTest(glibc=glibc):
                result = self.run_installer(FAKE_GLIBC=glibc)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.curl_log.read_text(), "")

    def test_empty_option_values_stop_before_package_invocation(self) -> None:
        for option in ("--tag", "--prefix", "--download-only"):
            with self.subTest(option=option):
                self.curl_log.write_text("")
                self.package_log.write_text("")
                result = self.run_installer(option, "")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.curl_log.read_text(), "")
                self.assertEqual(self.package_log.read_text(), "")

    def test_dangling_destinations_stop_before_download(self) -> None:
        for option in ("--prefix", "--download-only"):
            with self.subTest(option=option):
                destination = self.root / option.removeprefix("--")
                destination.symlink_to(self.root / "missing")
                self.curl_log.write_text("")
                result = self.run_installer("--tag", self.tag, option, str(destination))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.curl_log.read_text(), "")
                destination.unlink()

    def test_unsupported_or_old_native_distro_stops_before_download(self) -> None:
        for distribution, version in (("fedora", "40"), ("rhel", "8")):
            with self.subTest(distribution=distribution, version=version):
                self.set_os_release(distribution, version)
                self.curl_log.write_text("")
                self.package_log.write_text("")
                result = self.run_installer("--tag", self.tag)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.curl_log.read_text(), "")
                self.assertEqual(self.package_log.read_text(), "")

    def test_tag_without_the_leading_v_selects_the_same_release(self) -> None:
        for version in ("0.90.3", "1.0.0-rc.1"):
            with self.subTest(version=version):
                self.create_assets(version)
                result = self.run_installer("--tag", version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    f"/releases/download/v{version}/rustbgpd_{version}_amd64.deb\n",
                    self.curl_log.read_text(),
                )

    def test_candidate_installs_only_by_explicit_tag(self) -> None:
        self.create_assets("0.70.0-rc.1")
        for distribution, version, package in (
            ("debian", "12", "rustbgpd_0.70.0-rc.1_amd64.deb"),
            ("rocky", "9.5", "rustbgpd-0.70.0-rc.1-1.x86_64.rpm"),
        ):
            with self.subTest(distribution=distribution):
                self.set_os_release(distribution, version)
                self.package_log.write_text("")
                result = self.run_installer("--tag", "v0.70.0-rc.1")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    f"/releases/download/v0.70.0-rc.1/{package}\n", self.curl_log.read_text()
                )
                self.assertIn(package, self.package_log.read_text())

        # Without --tag a candidate is refused even if `latest` names one.
        self.curl_log.write_text("")
        latest = self.run_installer(
            FAKE_LATEST_URL="https://github.com/lance0/rustbgpd/releases/tag/v0.70.0-rc.1"
        )
        self.assertNotEqual(latest.returncode, 0)
        self.assertIn("non-stable release tag", latest.stderr)
        self.assertNotIn("releases/download/", self.curl_log.read_text())

    def test_non_stable_or_untrusted_tag_stops_before_artifact_download(self) -> None:
        for unsafe in ("v0.70", "v0.70.0-", "v0.70.0-rc..1", "v0.70.0-rc/1", "v0.70-rc.1", "0.90"):
            with self.subTest(unsafe=unsafe):
                result = self.run_installer("--tag", unsafe)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("requires a release tag", result.stderr)
                self.assertEqual(self.curl_log.read_text(), "")

        untrusted = self.run_installer(FAKE_LATEST_URL="https://example.invalid/tag/v0.69.0")
        self.assertNotEqual(untrusted.returncode, 0)
        self.assertIn("releases/latest", self.curl_log.read_text())
        self.assertNotIn("releases/download/", self.curl_log.read_text())


if __name__ == "__main__":
    unittest.main()
