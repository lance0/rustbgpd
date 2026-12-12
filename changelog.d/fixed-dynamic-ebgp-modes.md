### Fixed

- Dynamic ranges with `remote_asn = 0` now reject a local-AS OPEN with
  Bad Peer AS when their group enables route-server client mode, BGP Roles,
  next-hop ownership or private AS removal. A range pinned to the local ASN
  can no longer inherit `remove_private_as`.
