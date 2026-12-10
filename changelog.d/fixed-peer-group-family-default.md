### Fixed

- `SetPeerGroup` and `rbgp peer-group set --from-file` no longer turn omitted
  or empty `families` into an explicit IPv4-only list. Editing another group
  setting preserves IPv6 unicast for IPv6 members that inherit their families.
