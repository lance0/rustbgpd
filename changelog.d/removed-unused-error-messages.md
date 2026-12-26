### Removed

- The proto messages `ErrorDetail`, `BgpProtocolError`, `ResourceLimitError`
  and `ConfigError`, which no RPC ever used. Remove references to them from
  your code when you generate stubs again. Errors that need a machine-readable
  reason carry `google.rpc.ErrorInfo`.
