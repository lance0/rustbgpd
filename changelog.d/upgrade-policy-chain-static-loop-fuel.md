### Upgrade notes

- Policy chains whose combined static loops over named ASN sets exceed
  1,000,000 iterations are now refused at load instead of running out of fuel
  per route; the sum is the worst case, so loops in terms that exclude each
  other by their conditions both count. Run `rustbgpd --check` with the new
  binary before upgrading, and use fewer or smaller named-set loops or set
  membership probes (`in`) if a chain is rejected. Finish any pending
  confirmed transaction before the upgrade; `--check` does not read its
  saved configuration.
