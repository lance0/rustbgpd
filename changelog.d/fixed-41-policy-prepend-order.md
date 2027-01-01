### Fixed

- `ComparePolicy` rejects cumulative `AS_PATH` prepends over 255 ASNs with
  `INVALID_ARGUMENT`, not `newly_rejected`. Checks and reloads diagnose cyclic
  or oversized `.rpol` `apply` chains before prepend errors. The eight-edge
  import limit includes shared modules; expression depth 128 combines
  arithmetic and Boolean operators.
- Policy functions can return `let` or `for` parameters without parentheses.
  Formatters separate `apply` statements, not `apply(...)` predicates. `rbgp
  policy fmt --check` explains line-ending and final newline differences.
- Tests credit final deciding `else` branches even in called policies. Negated
  next-hop and peer IP parameter matches get missing-field warnings. Forwarded
  scalars no longer mask unused sets of the same name.
- `TestPolicy` and `rbgp policy test` report an unknown remote AS in
  `diagnostics` and leave `peer.asn` unset instead of using zero.
