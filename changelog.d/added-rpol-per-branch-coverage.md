### Added

- `rbgp policy check --coverage` (text and `-j` JSON): terms with `else if` chains or nested `if` statements now report per-branch `evaluated` and `matched` counts named consistently with explain traces (`t.1`, `t.2`, …, `t`). JSON adds an optional `branches` array on chain terms and omits it for flat `if` and non-chain terms, keeping flat `if` output unchanged.
