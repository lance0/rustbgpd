### Fixed

- Keep an annotated config: the first rewrite drops comments and sets `0600`.
  Local text commands warn if they can read it. Write errors name the
  directory; history and BLACKHOLE receipt errors name the path. `--check`
  identifies whose permissions it checks. Offline migration and dry run
  enforce startup size limits before and after normalization without damaging
  the file.
- `rbgp reload` and `config last-reload` show load errors with settings and
  positions, not secrets or guesses between matching neighbors. Stream errors
  give limits; empty BMP monitor errors include `loc_rib`. `config effective`
  shows inherited and overridden static `role` and `remove_private_as`.
- For a SIGHUP refusal both diffs exit 1 and show no applied edits or resets.
  Rejected plans offer no partial changes. Previews distinguish TCP-AO
  rotations from restart-only first L2VNI, `advertise_svi_mac` or IP-VRF
  additions. `ApplyEvpnRuntime` alone does not change the file preview
  baseline.
- Diffs separate dynamic range and session resets, including sequential resets
  before a group override. A pinned timer beside a description change no
  longer predicts a reset on a generation reload.
- `rbgp config history` counts interface peers even in oversized snapshots,
  marks the newest row ineligible for rollback and records callers on new
  peer, range, group, policy, chain, neighbor-set and FIB edits.
- A failed reload keeps conditional advertisements with the restored config.
  `max_prefixes_out_ipv4_unicast` and `max_prefixes_out_ipv6_unicast` no
  longer transfer to replacements; live sessions retain failed limits until
  restart (`bucket="prefix_limit.activate"`). Link-local addresses stay
  reserved until apply. Removal clears holds even after a failed rebuild.
- A failed apply, abort or missed confirmation preserves disabled dynamic
  members and prefix countdowns. A narrower trial range cannot take saved
  drains, refreshes or export retries. Temporary static deletion preserves
  them for the first matching rollback reconnect; permanent removal or failed
  replacement ends them. Crash-latched members respect drain clears and
  release slots on range removal.
- State-file pipes no longer stall startup. Logs and `rustbgpd
  --release-core-isolation` explain damaged receipt recovery.
