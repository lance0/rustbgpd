### Upgrade notes

- SIGHUP now refuses more combinations with a TCP-AO rotation or a listener MD5
  or GTSM edit. An import policy change can no longer come together with:
  - a change of an inbound prefix limit or `max_prefix_action`, even on a
    different peer;
  - a change of `discard_path_attributes`, `accept_origin_validation_state` or
    `next_hop_ownership` on a neighbor that the policy change reaches through
    its peer group, a named policy or the global chain. A neighbor or peer
    group whose own entry changes both is still accepted.

  Changes to `.rpol` files, datasets and neighbor sets count as import policy
  changes. Check with `rustbgpd --diff`, which prints `SIGHUP reload route:
  rejected` and still exits 1. It does not compare the contents of datasets.
  Reload the authentication edit first, then the rest together.
