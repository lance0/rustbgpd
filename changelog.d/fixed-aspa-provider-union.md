### Fixed

- The RTR v2 client rejects an ASPA announcement that lists the customer
  as its own provider and sends Error Report code 9. When caches disagree,
  `rbgp rpki aspa` and `LookupAspa` now omit AS 0 if any cache names a
  nonzero provider. An AS 0-only attestation still means no providers.
