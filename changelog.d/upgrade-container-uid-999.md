### Upgrade notes

- The host-network container examples and `rustbgpd-container.service` now
  start the container as root only to hand over to uid/gid 999 with `setpriv`,
  retaining `NET_BIND_SERVICE` as an ambient capability. The host config and
  state directories must be owned by uid/gid 999, matching bridge networking;
  a root-owned state directory is refused at startup, and a root-owned `0700`
  directory can report the retired commit-confirm authority error because uid
  999 cannot traverse it. Stop the container and
  `sudo chown -R 999:999 /etc/rustbgpd /var/lib/rustbgpd` before restarting.
  See [container deployment](../docs/how-to/deployment.md#host-networking-and-privileged-bgp-ports).
