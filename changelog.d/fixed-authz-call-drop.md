### Fixed

- gRPC calls dropped before the handler responds now produce one `grpc_authz`
  audit record and increment `bgp_grpc_authz_decisions_total` with the existing
  `handler_cancelled` result. A pending config transaction can still commit
  after the client disconnects.
