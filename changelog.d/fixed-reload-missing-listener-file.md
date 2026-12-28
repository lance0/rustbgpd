### Fixed

- SIGHUP applies the other edits when a gRPC listener's old token or TLS file
  is gone and the config no longer names it. Before, every reload was refused
  until a restart or until the file was back. The reload settles as
  `known_partial` at `grpc_credentials.reload`, the log names the file, and
  every listener keeps its credentials. A bad file that the config itself
  names still refuses the whole reload.
