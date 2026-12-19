### Upgrade notes

- Upgrade `rustbgpd` before adding `max_prefixes_linkstate` or
  `max_prefixes_linkstate_vpn` to a neighbor or peer group, even if a newer
  `rbgp doctor` recommends them. Remove both keys before downgrading.
  Older daemons reject configurations containing either key.
