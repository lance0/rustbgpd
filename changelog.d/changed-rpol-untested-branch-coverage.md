### Changed

- `rbgp policy check --coverage -j`: an `untested` policy without parameters now includes zero-count `branches` entries for its `else if` chains and nested `if` terms; an `untested` policy with parameters and an `apply-only` policy omit `branches` because branch names depend on call arguments. Text output is unchanged. Call attribution resolves an inlined term through a per-policy source-term index instead of rescanning the callee's source terms for each inlined term.
