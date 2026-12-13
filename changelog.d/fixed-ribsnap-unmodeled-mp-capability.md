### Fixed

- `rbgp diff snapshot from-bmp` no longer assumes implicit IPv4 unicast when a
  BMP Peer Up OPEN advertises only an unmodeled multiprotocol family (such as
  SR Policy); OPENs with no multiprotocol capability at all still imply IPv4
  unicast.
