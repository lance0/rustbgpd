### Added

- In `.rpol`, use `route.as-path.first` to match the first ASN without a
  regular expression and `route.as-path.unique-len` to count hops without
  counting repeated sequence ASNs. Both support comparisons, arithmetic
  and ASN sets.
