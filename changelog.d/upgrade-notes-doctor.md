### Upgrade notes

- Review automation that uses the exit code of `rbgp doctor`: 2 for a failed
  check, 0 for warnings only, 1 for a command or output error. These results
  changed:
  - Any panic report found on the daemon's host fails, even one that cannot go
    in the bundle. An unreadable crash directory or a missing parent
    directory warns. A missing crash directory under an existing parent
    still passes.
  - A failed EVPN core isolation action fails even if doctor cannot read the
    daemon's config.
  - A neighbor that is down for an unknown time warns. It used to fail on the
    age of an unrelated event. A hold after repeated session crashes, or by a
    prefix limit with no armed restart, fails if doctor can tell that it is at
    least two minutes old. A prefix-limit hold with an armed restart warns
    instead.
- `pre_upgrade` in `rbgp doctor --pre-upgrade FILE --json` now covers a period,
  from the new `observation_started_at_unix_seconds` to
  `observed_at_unix_seconds`. A config transaction can still start during or
  after it.
- Use `stale`, not a zero message count, to find a neighbor that did not
  answer. Stale rows now keep the neighbor's message totals. `rbgp summary`
  marks a peer kept only for restart recovery as `retention only`, and
  `rbgp top` shows `Retained`.
- Expect new checks, including `config_history.writable`,
  `config_history.disk`, `config_history.current`, `config.transaction`,
  `daemon.clock`, `daemon.log_loss`, `dynamic_neighbors.limit`,
  `reflection.non_clients`, RPKI near-expiry, policy input, lease-expiry,
  malformed-update and FlowSpec checks:
  - `config_dir.writable` (local daemon only) warns if the daemon cannot write
    the directory of its config file, or if `rbgp config apply --confirm-id`
    would refuse its owner or mode. Mounting the directory read-only passes
    with a note. Mounting only the file read-only does not exempt the directory.
  - `config_history.writable` and `config_history.disk` can fail doctor with
    exit 2 when the history directory is unusable. With a usable last-persist
    marker, `config_history.current` warns if history is empty or the newest
    row is unreadable. An older row passes with a note. A current or newer
    row produces no check.
  - `fib.kernel_failures` warns if any kernel FIB operation (write, setup or
    dump) has failed or had an unknown outcome since the daemon started.
- Some existing doctor check messages now add the command to run, such as
  `rbgp neighbor ADDRESS enable` or `rbgp metrics`, and a peer's saved error is
  labeled `last recorded error (may predate this outage)`. Scripts that match
  the old text need updating.
- An RPKI record-limit warning covers refusals since the daemon started. Read
  the cache session check for the current state.
- Doctor can now probe link-local IPv6 listeners, also with `listen_port = 0`.
- Read the bundle's path from `bundle` in the JSON result. If the default name
  is taken, doctor adds a number. If it cannot store the bundle in the working
  directory, it tries the state directory and then the temporary directory.
  `--output` still overwrites the named file. `sections.crashes` and
  `sections.session_events` say whether that evidence is incomplete.
  Match `collected:`, `detected:` or `unavailable:` in `sections.crashes`
  instead of the old `collected (...)` text.
- The daemon now keeps the panic report that it has just written, even after
  the clock moved backward. It could delete it when ten older reports existed.
