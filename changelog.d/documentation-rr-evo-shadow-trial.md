### Documentation

- Record a route-reflector shadow comparison against cJunos Evolved
  25.2R1.8-EVO with the same harness as the vJunos-router run: 300 IPv4 and
  IPv6 unicast prefixes from two clients compare in sync, and changing one
  rustbgpd setting changes only that attribute
  ([receipt](../docs/artifacts/interop/rr-evo-bmp-20261206T012938Z/README.md)).
  The trial driver selects the incumbent with `INCUMBENT=vjunos|evo`.
