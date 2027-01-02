### Added

- BMP `rib_in_post` (RFC 7854, L=1, O=0) replays accepted unicast and VPN
  on connect and Peer Up. Peer Down ends it even during GR. Only `rib_in_pre`
  mirrors raw UPDATEs. Both mark negotiated families with End-of-RIB;
  `loc_rib` marks all four. See [BMP views](../docs/reference/configuration.md#bmp).
