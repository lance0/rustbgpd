### Upgrade notes

- Consumers of `rbgp policy conditional-advertisements --json` or of
  `ListConditionalAdvertisements` that read `attached_peers` must read
  `attached_neighbors` instead: one object per attached neighbor with
  `peer_address` and, for a link-local neighbor, `peer_interface`. Two
  neighbors on one link-local address are two entries, as before.
