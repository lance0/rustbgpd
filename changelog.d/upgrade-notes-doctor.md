### Upgrade notes

- Review automation that uses the exit code of `rbgp doctor`: 2 for a failed
  check, 0 for warnings only, 1 for a command or output error. These results
  changed:
  - Any panic report found on the daemon's host fails, even one that cannot go
    in the bundle. A crash directory that cannot be read only warns.
  - A failed EVPN core isolation action fails even if doctor cannot read the
    daemon's config.
  - A neighbor that is down for an unknown time warns. It used to fail on the
    age of an unrelated event. A hold after repeated session crashes, or by a
    prefix limit, fails if doctor can tell that it is at least two minutes old.
- `pre_upgrade` in `rbgp doctor --pre-upgrade FILE --json` now covers a period,
  from the new `observation_started_at_unix_seconds` to
  `observed_at_unix_seconds`. A config transaction can still start during or
  after it.
- Use `stale`, not a zero message count, to find a neighbor that did not
  answer. Stale rows now keep the neighbor's message totals. `rbgp summary`
  marks a peer kept only for restart recovery as `retention only`, and
  `rbgp top` shows `Retained`.
- Expect two new checks:
  - `config_dir.writable` (local daemon only) warns if the daemon cannot write
    the directory of its config file, or if `rbgp config apply --confirm-id`
    would refuse its owner or mode. A read-only mount passes with a note.
  - `fib.kernel_failures` warns if a kernel route write has failed or had an
    unknown outcome since the daemon started.
- An RPKI record-limit warning covers refusals since the daemon started. Read
  the cache session check for the current state.
- Doctor can now probe link-local IPv6 listeners, also with `listen_port = 0`.
- Read the bundle's path from `bundle` in the JSON result. If the default name
  is taken, doctor adds a number. If it cannot store the bundle in the working
  directory, it tries the state directory and then the temporary directory.
  `--output` still overwrites the named file. `sections.crashes` and
  `sections.session_events` say whether that evidence is incomplete.
- The daemon now keeps the panic report that it has just written, even after
  the clock moved backward. It could delete it when ten older reports existed.
