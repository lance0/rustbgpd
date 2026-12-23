### Upgrade notes

- SIGHUP now also rejects a TCP-AO rotation or a listener MD5 or GTSM edit that
  is combined with an import policy change and a change of an inbound prefix
  limit or inbound route checks (`discard_path_attributes`,
  `accept_origin_validation_state`, `next_hop_ownership`), even on different
  peers. Changes to `.rpol` files, datasets and neighbor sets count as import
  policy changes. A neighbor whose own entry changes both authentication and
  import policy or inbound settings is still accepted. Check with
  `rustbgpd --diff`, which prints `SIGHUP reload route: rejected` and still
  exits 1. Reload the authentication edit first, then policy and inbound
  settings together.
