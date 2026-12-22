### Upgrade notes

- The host-network container unit file changed and must be replaced before
  restarting: from v0.89.0 install `share/systemd/rustbgpd-container.service`
  from the release tarball, or `examples/systemd/rustbgpd-container.service`
  from the release tag's source tree; the v0.88.0 tarball has no such file.
  The new unit reads `/etc/default/rustbgpd-container` and starts
  the container as root only to hand over to uid/gid 999 with `setpriv`. Stop
  the service, move `/etc/rustbgpd/rustbgpd-container.env` to
  `/etc/default/rustbgpd-container` (`root:root`, mode 0644), remove the old
  file, set `RUSTBGPD_IMAGE` to the new release, `sudo chown -R 999:999 /etc/rustbgpd /var/lib/rustbgpd`, install the
  new unit, run `sudo systemctl daemon-reload`, and start it. Manual
  `docker run` users must apply the same ownership change and use the new
  `setpriv` command. See
  [container deployment](../docs/how-to/deployment.md#host-networking-and-privileged-bgp-ports).
