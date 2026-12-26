### Upgrade notes

- Read `page_version.epoch` as a decimal string in `rbgp evpn received`
  and `advertised`, both plain `-j` and `--json-version 1`. This one-time
  pre-freeze exception changes the type in place to preserve all 64 bits.
  Accept numbers from older CLIs during upgrades. The RPC is unchanged.
