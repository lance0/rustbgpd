### Changed

- [`rbgp config import`](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp)
  now maps BIRD, FRR and GoBGP source IPs to `local_address` on neighbors
  and groups. Check the inbound destination as well as the outgoing source.
  Interface names and incompatible addresses still need manual review.
  A fully translated source setting no longer forces exit 2.
