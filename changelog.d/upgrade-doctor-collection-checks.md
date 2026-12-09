### Upgrade notes

- `rbgp doctor` exits 2 when `GetGlobal` or `ListNeighbors` fails, reporting
  `collect.global` or `collect.neighbors` as red, and adds a yellow
  `collect.<source>` check when `GetMetrics`, `GetEffectiveConfig`,
  `GetBfdSessions`, `ListDynamicNeighbors`, `ListSessionEvents` or
  `ListPolicyEvents` fails. Monitoring that runs doctor with a restricted
  token, or against an older daemon without one of these methods, may see
  new red or yellow checks; each names the RPC and the evidence it would
  have provided. Without a verified local daemon process,
  `state_dir.writable` is judged for the invoking user, so a root doctor run
  with the daemon down reports a directory owned by the daemon user as
  yellow.
