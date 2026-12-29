### Fixed

- `rustbgpd-mcp`: `rbgp_explain_import` works without `family`; it takes the
  family from the prefix. A prefix with too many paths now names `path_id` as
  the way out.
- `rustbgpd-mcp`: `rbgp_list_rejected` returns 100 routes unless `limit` asks for
  up to 1,000, and counts the rest in `truncated_by_limit`. It used to return
  every rejected route of the peer.
- `rustbgpd-mcp`: `rbgp_list_peers` reports `state: "stale"` for a session that
  did not answer in time, instead of `idle`. It adds the description, last error,
  prefix limits and retained stale routes under the names of
  `rbgp neighbor --json`.
- `rustbgpd-mcp`: an error says whether to repeat the call, in its text and in
  `error.data.retryable`. A daemon that is stopping and a TLS failure are final;
  a busy or unreachable daemon is not. See
  [mcp-server.md](../docs/how-to/mcp-server.md).
- `rustbgpd-mcp`: the explain tools add the export policy trace, the decision
  cache's evictions, and the ORR, Add-Path and ASPA fields. `rbgp_test_policy`
  reports a clamped `limit` and samples that were cut at 100.
