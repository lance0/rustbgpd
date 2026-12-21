### Upgrade notes

- SIGHUP now rejects a TCP-AO rotation or listener MD5/GTSM edit combined
  with both a policy change and an export setting change, even on different
  peers. This includes changing a dynamic group's chain and enabling
  `route_server_client`, or moving `remove_private_as` from a group to its
  members while editing policy. Check with `rustbgpd --diff`. Split into two
  reloads: apply authentication first, then policy and export settings together.
