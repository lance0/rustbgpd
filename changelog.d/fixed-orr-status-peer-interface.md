### Fixed

- ORR status now names the [interface of a link-local neighbor](../docs/reference/api.md#scoped-neighbor-identity)
  (`fe80::1%eth0`), so two neighbors with the same address bound to different
  vantages can be told apart. `ListOrrStatus` reports the scoped string in
  `vantages[].peers` (no schema change), and `rbgp orr` shows it in both the
  `Peers` column and `--json` output.
