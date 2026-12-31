### Fixed

- An Add-Path client no longer receives a duplicate UPDATE when an
  AS path changes only in how many of its leading ASNs export policy
  supplied. Route-server control prepends still use the announcing ASN.
