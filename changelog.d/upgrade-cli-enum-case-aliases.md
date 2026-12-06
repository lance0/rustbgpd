### Upgrade notes

- Scripts that pass `rbgp` the other case spelling of a value now fail with
  exit 64. Use the accepted spelling; behavior is unchanged:

  | Flag | Removed | Use |
  | --- | --- | --- |
  | `rib --rpki-state` | `not-found` | `not_found` |
  | `events ... --type` | kebab-case names such as `best-changed` | `best_changed` |
  | `diff ... --ignore-attribute` | kebab-case names such as `as-path` | `as_path` |
  | `diff snapshot from-mrt --view` | `adj_rib_out_capture`, `loc_rib`, `adj_rib_in` | `adj-rib-out-capture`, `loc-rib`, `adj-rib-in` |
  | `rpki verify-path --role` | `route-server` | `route_server` or `rs` |
  | `rpki verify-path --role` | `route-server-client`, `rs_client` | `route_server_client` or `rs-client` |
  | `--family` | `ipv4-unicast`, `ipv6-unicast` | `ipv4_unicast`, `ipv6_unicast` |
  | `--family` | `ipv4-flowspec`, `ipv6-flowspec` | `ipv4_flowspec`, `ipv6_flowspec` |
  | `--family` | `l3vpn-ipv4-flowspec`, `l3vpn-ipv6-flowspec` | `l3vpn_ipv4_flowspec`, `l3vpn_ipv6_flowspec` |
  | `--family` | `bgp-ls` | `linkstate`, `bgpls` or `bgp_ls` |
  | `--family` | `linkstate-vpn`, `bgpls-vpn`, `bgp-ls-vpn` | `linkstate_vpn`, `bgpls_vpn` or `bgp_ls_vpn` |
  | `rib vpn --family` | `vpn-ipv4`, `vpn-ipv6` | `vpnv4`, `vpnv6`, `vpn_ipv4` or `vpn_ipv6` |
  | `rib labeled --family` | `labeled_v4`, `labeled_v6` | `labeled-v4`, `labeled-v6` |
