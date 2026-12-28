### Added

- `rbgp doctor` now reports pending confirmations, recent automatic rollbacks,
  config history problems, missing policy inputs, cache data nearing expiry,
  dynamic peer refusals and missing FlowSpec negotiation. It also shows
  historical log loss, RPC and TLS failures, lease expiries, malformed updates,
  reflector roles and sampled FlowSpec export policy decisions.
  **Operator-visible:** an unusable or full history directory can now make
  doctor exit 2. Scripts reading format 2 bundles should accept additional
  checks. See [what doctor can and cannot see](../docs/reference/operations.md#what-doctor-can-and-cannot-see).
