### Added

- The Prometheus rules now warn about lost log lines, expiring gRPC server
  certificates, repeated gRPC failures and unexpected or failed configuration
  rollbacks. Use target labels to watch continuous injection leases and full
  FlowSpec exports, or to skip the empty inbound table warning on send-only
  daemons.
