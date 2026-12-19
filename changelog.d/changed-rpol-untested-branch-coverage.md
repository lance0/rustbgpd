### Changed

- `rbgp policy check --coverage`: terms with `else if` chains or nested `if` in untested unparameterized policies now list their branches with zero counts; untested parameterized policies omit `branches` because branch names depend on call arguments. Call attribution resolves an inlined term through a per-policy source-term index instead of rescanning the callee's source terms for each inlined term.
