### Fixed

- `ComparePolicy` rejects cumulative prepends over 255 ASNs with
  `INVALID_ARGUMENT`. `.rpol` checks count shared imports toward the
  eight-edge limit and mixed expressions toward depth 128.
- Policy functions can return `let` or `for` parameters without parentheses.
  Formatting preserves `apply(...)` predicates and diagnoses newline
  differences.
- Coverage counts deciding `else` branches in called policies. Negated IP
  matches get missing-field warnings. Forwarded scalars no longer hide unused
  sets.
- `TestPolicy` and `rbgp policy test` report unknown remote ASNs in
  `diagnostics` and leave `peer.asn` unset.
