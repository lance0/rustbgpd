### Fixed

- A reload that combines a TCP-AO rotation, or an MD5 or GTSM edit, with an
  import policy change and a change of `discard_path_attributes`,
  `accept_origin_validation_state` or `next_hop_ownership` is now refused
  before it has any effect. Before, the running session briefly judged routes
  by the new policy with the old settings. Reload the authentication change
  separately. A neighbor whose own entry changes both authentication and
  import policy or inbound settings is still accepted, because that record is
  rebuilt once.
