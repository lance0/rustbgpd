### Fixed

- `rbgp` refuses parent options that a subcommand does not read instead of
  ignoring them: `rib add` and `rib delete` reject parent route filters,
  `flowspec add` and `flowspec delete` reject the parent `--family` and name
  the child option, and `evpn` rejects `--route-type`, `--neighbor`, and
  `--rd` before subcommands that do not list routes. Supplying `--family` both
  before and after `flowspec received` or `advertised` is refused like the
  other route views. The `--json-version` help lists the commands that accept
  it and the major version each accepts.
