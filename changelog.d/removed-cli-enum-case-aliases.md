### Removed

- `rbgp` accepts one spelling per enum value: the spelling that output, JSON,
  the proto and the config echo back. That is snake_case everywhere except
  `diff snapshot from-mrt --view`, which keeps kebab-case. The other case
  spelling of each value is removed. This covers the hidden
  `--rpki-state not-found`, the kebab-case event `--type` names, the kebab
  `--ignore-attribute` names, `--view adj_rib_out_capture`, the
  `rpki verify-path --role` spellings `route-server`,
  `route-server-client` and `rs_client`, and the kebab-case `--family`
  labels. A removed spelling is a usage error (exit 64) that names the
  accepted one. The short names `ipv4`, `ipv6`, `bgpls`, `linkstate`,
  `vpnv4`, `labeled-v4`, `rs` and `rs-client` are unchanged.
