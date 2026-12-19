### Upgrade notes

- FlowSpec scripts using `--json-version 2` must read `component_details`:
  `rbgp-json/2.0` omits the legacy `components` array from `flowspec`,
  `flowspec received`, and `flowspec advertised`. Stay on `--json-version 1`
  (or plain `-j`) to retain `components` until the next major version. See
  [FlowSpec read-back](../docs/reference/api.md#flowspec-read-back).
