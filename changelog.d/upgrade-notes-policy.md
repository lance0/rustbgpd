### Upgrade notes

- Check AS-path filters, and remove workarounds, where export policy and a
  route-server control community both prepend. The control now repeats the
  leftmost ASN from before export policy, not the ASN that the policy added.
  For `65010 64510`, a policy prepend of `64496` and `RS:102:65001` now send
  `65010 65010 64496 65010 64510` to AS 65001, not
  `64496 64496 64496 65010 64510`. One prepend alone works as before. The
  `rs_control_prepend` step in
  `rbgp rib --prefix PREFIX advertised PEER --explain` shows the path.
- Check `.rpol` terms that set the next hop to `self` or an IPv6 address and
  then to an IPv4 address. On IPv6 unicast routes the first setting now takes
  effect. Before, neither did. `rbgp policy stats` shows an extra row for such
  a term.
- Rerun `rbgp policy check` on tests that assert the removal of a raw route
  target or route origin. They now match the same target in any encoding, so
  `not removed` can fail, and `removes` and `only removes` can pass, where they
  did not before. Live routes are not affected. Tests for added communities
  still compare the exact bytes.
