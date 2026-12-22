# Runs the SONiC virtual-switch VM. All of its networking is QEMU user mode,
# so the container needs /dev/kvm and no added capability.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client qemu-system-x86 sshpass \
    && rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
ENTRYPOINT ["/bin/sh", "/start.sh"]
