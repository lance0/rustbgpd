### Upgrade notes

- SIGHUP now also rejects a TCP-AO rotation or a listener MD5 or GTSM edit that
  is combined with an import policy change and an inbound prefix-limit change,
  even on different peers. Changes to `.rpol` files, datasets and neighbor sets
  count as import policy changes. Check with `rustbgpd --diff`, which prints
  `SIGHUP reload route: rejected` and still exits 1. Reload the authentication
  edit first, then policy and limits together.
