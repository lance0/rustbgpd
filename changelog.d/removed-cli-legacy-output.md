### Removed

- `rbgp policy check -j` no longer emits the `diagnostics` string array,
  which only repeated the compile-error messages that `findings` carries with
  their locations. The document is now `rbgp-policy-check/2.0`.
- `rbgp --json flowspec` and the FlowSpec received views no longer emit the
  formatted `components` strings beside the typed `component_details`
  records.
- `rbgp events watch --type` and the other `rbgp events` `--type` filters no
  longer accept the undocumented synonyms `dataplane_changed`, `fib_installed`,
  `fib_withdrawn`, `fib_failed` and `lagged`. A removed name fails with an
  error that names its replacement. `rbgp watch` is unchanged.
