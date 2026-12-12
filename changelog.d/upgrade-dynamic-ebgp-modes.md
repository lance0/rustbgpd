### Upgrade notes

- Before upgrading, move same-AS peers out of wildcard ranges that inherit
  eBGP-only settings. Use a static neighbor or a more-specific range pinned
  to the local ASN with a separate group that omits those settings. Remove
  `remove_private_as` from local-AS groups or configuration validation will
  fail. Wildcard ranges without eBGP-only settings still accept same-AS peers.
