### Upgrade notes

- Before you go back to v0.89.1, remove `retain_pre_policy` from every neighbor
  and peer group. v0.89.1 does not start with a config file that contains it.
  A config saved by this release has the key only if you set it, but
  `rbgp config effective` always prints it.
