### Fixed

- Reject `(` and `)` in TOML `[policy.definitions]` names during config
  validation and policy API updates. Previously, a TOML policy named like a
  parameterized `.rpol` call (for example `customer-in(200)`) loaded and
  silently shadowed the `.rpol` template when referenced in a policy chain.
