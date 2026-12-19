### Changed

- `rbgp policy check --coverage`: terms with `else if` chains or nested `if` in untested or apply-only policies now list their branches with zero counts. Call attribution uses a per-policy term index, so `rbgp policy check` stays linear in the number of inlined callee terms.
