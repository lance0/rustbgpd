### Upgrade notes

- After you change or remove a gRPC listener's token or TLS paths, keep the old
  files until you restart. If one is gone, SIGHUP now applies your other edits,
  but no listener gets new credentials. The reload reports `known_partial` at
  `grpc_credentials.reload`, and the log names the file. Restore the file or
  restart. Before, the daemon refused every reload in this state.
- A missing file that the edited config names for an enabled listener still
  stops the whole reload, at `parse.preflight`. If you renew a certificate and
  key in place and they do not match, that check can pass. The reload then
  fails at `grpc_credentials.reload` and the old credentials stay. See
  [credential reloads](../docs/reference/operations.md#configuration-reload-sighup).
- SIGHUP no longer refuses a file that changes a gRPC listener together with its
  `[security.grpc.roles]`. Both wait for a restart, and your other edits apply.
- SIGHUP can now remove a gNMI dial-out target, or give it new TLS files, after
  its old files are gone. Before, the missing files blocked every reload. The
  new files must be valid.
- Restart to enable the first TCP-AO key on an existing unauthenticated dynamic
  range. After SIGHUP alone, the range still accepts sessions without
  authentication. Before, SIGHUP removed the range until a restart. Its other
  edited settings still apply at once, so do not remove the range's TTL
  security in the same edit.
- Restart to change a dynamic range, or addresses in it, from TCP MD5 to TCP-AO.
  SIGHUP refuses the whole file. If the peer group sets `md5_password`, use a
  different group for the range.
- To change `remote_asn` on an existing dynamic range, use SIGHUP, not
  `rbgp config apply`. The new value applies to future connections.
