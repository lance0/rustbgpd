#!/bin/sh
# Unpack the image once, then boot it. The first NIC is the management port.
set -eu
disk=/disk/sonic-vs.img
if [ ! -e "$disk" ]; then
    gunzip -c /sonic-vs.img.gz > "$disk.partial"
    mv "$disk.partial" "$disk"
fi
exec qemu-system-x86_64 -name sonic -machine q35,accel=kvm -cpu host -smp 4 -m 6144 \
    -nographic -monitor none -serial file:/disk/console.log \
    -drive "file=$disk,if=virtio,format=qcow2" \
    -netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:2222-:22 -device e1000,netdev=mgmt
