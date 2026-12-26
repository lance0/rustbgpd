### Fixed

- `[global.telemetry.grpc_tcp]` with `enabled = false` and no
  `[global.telemetry.grpc_uds]` table was refused, although the local socket is
  on by default. It is now accepted.
- The config JSON Schema refused a repeated type code in
  `discard_path_attributes`. The daemon accepts it, and now the schema does too.
