### Upgrade notes

- `rbgp policy check -j` consumers read compile errors from `findings`
  (entries with `severity: "error"`) instead of `diagnostics`, and expect
  `format_version` `2.0`. A consumer that checks the major version, as the
  format contract asks, sees the change.
- `rbgp --json flowspec` consumers read `component_details` (`type`,
  `prefix`, `value`, `offset`) instead of the `components` strings.
- Event `--type` filters use the documented names:

  | Removed | Use |
  | --- | --- |
  | `dataplane_changed` | `dataplane_status_changed` |
  | `fib_installed` | `dataplane_route_installed` |
  | `fib_withdrawn` | `dataplane_route_withdrawn` |
  | `fib_failed` | `dataplane_route_failed` |
  | `lagged` | `stream_lagged` |
