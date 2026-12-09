### Fixed

- `rbgp doctor` checks what the daemon will actually use. With the daemon
  down, `bgp.listener` test-binds each `[global].listen_addresses` entry
  instead of only `0.0.0.0`, so an address not assigned on the host is red
  rather than green while the daemon exits at startup.
  `state_dir.writable` applies the daemon's startup rule for the runtime
  state directory (a directory, not a symlink, owned by the daemon user, not
  writable by group or others) for the verified local daemon's user, plus
  owner read, write and search permission, instead of asking whether the
  invoking user can write it; run as root or as the daemon user, it no
  longer passes a directory the daemon refuses. A regular file or a dangling
  symlink at the path is red rather than reported as not yet created. A
  read-only mount is red, a relative path resolves against
  the daemon's working directory, and a daemon under another root directory
  skips the state-dir and crash checks with "run doctor inside the daemon's
  mount namespace".
- `rbgp doctor` names a max-prefix or session-crash latch holding an unbound
  interface-only neighbor down as `interface_only.<if>.session`, with
  `rbgp neighbor <if> enable`, instead of saying the session starts when the
  link comes up. A max-prefix restart countdown stays a yellow timed hold.
- A failed doctor collection RPC is now a `collect.<source>` check naming the
  RPC and the missing evidence, so the JSON `ok` field no longer reads `true`
  beside a partial report. See
  [Support bundles](../docs/reference/operations.md#support-bundles-and-triage-checks-rbgp-doctor).
