### Fixed

- `rustbgpd --check` explains whose permissions it checks before suggesting
  changes to gRPC keys or tokens. The [Python example](../examples/python-client/README.md)
  explains how to distinguish missing and untrusted client certificates.
  The [mitigation guide](../docs/explanation/use-cases.md) covers rule expiry,
  local read-back and audit records.
