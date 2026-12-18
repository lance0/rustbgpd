### Changed

- `rbgp -j --json-version 2 flowspec` selects `rbgp-json/2.0` and omits the
  legacy formatted `components` array from selected, received, and advertised
  rows. `component_details` remains; `--json-version 1` still reports 1.6 and
  retains `components`. See [FlowSpec read-back](../docs/reference/api.md#flowspec-read-back).
