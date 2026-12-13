### Upgrade notes

- IPv6 link-local addresses in neighbor-set `addresses` and `.rpol`
  `peer.address` comparisons now fail validation, even with only one peer.
  An address such as `fe80::1` can match peers on multiple interfaces.
  Before upgrading, check the active configuration (including sets saved by
  `PolicyService`) with the new `rustbgpd --check`. Replace these addresses
  with `peer_groups` (`peer.group` in `.rpol`), or use `remote_asns`
  (`peer.asn`) if the policy should match the entire AS. Startup rejects
  an uncorrected configuration; a rejected reload keeps the running policy.
