### Fixed

- Config write errors name the directory to fix. For an existing tarball
  or source install, run `sudo chown rustbgpd:rustbgpd /etc/rustbgpd`.
  Keep an annotated copy. The first rewrite drops comments and sets mode
  `0600`. Local text commands warn if they can read the original. A plan
  for the daemon's own file suggests reload. Plans that change only
  policy definitions name them. History marks the newest row ineligible
  for rollback.
- `rbgp config history` adds `principal=` for peer, range, group, policy,
  chain, neighbor set and FIB edits. Older rows stay `unknown`.
- `rbgp reload` and `config last-reload` show load errors. Diagnostics name
  the setting and position but hide sensitive source lines. `--check`
  explains whose permissions it checks. Stream errors give size limits.
  Empty BMP monitor errors include `loc_rib`. Config history and BLACKHOLE
  receipt errors name the path.
- If SIGHUP would reject a file, `rustbgpd --diff` and `rbgp config diff`
  show no applied changes or resets and exit 1, even where they exited 0.
  Rejected plans no longer offer partial changes.
- If startup lacked an L2VNI, `advertise_svi_mac` or IP-VRF, adding the
  first now waits for restart while other edits apply. Previews say so.
  `ApplyEvpnRuntime` alone does not update the file preview baseline.
- Previews show TCP-AO rotations as reloadable. Explicit defaults, empty
  `[bmp]`, `[rpki]` or `[gnmi_dialout]` tables and `worker_threads = 0`
  match omission. Renumbered `.rpol` sets no longer flag import changes.
- After a crash or power loss, startup saves the unconfirmed config as
  `<config>.unconfirmed-<16 hex digits>` and restores the old file.
  A leftover `commit-confirm-v3-prior.toml` no longer blocks apply.
  Plan and apply fail without changes if temporary storage cannot sync.
- Failed reloads no longer transfer `max_prefixes_out_ipv4_unicast` or
  `max_prefixes_out_ipv6_unicast` to a replacement neighbor. Live sessions
  keep failed limits until restart. Look for `bucket="prefix_limit.activate"`.
  Conditional advertisements follow the restored config.
- Reload keeps link-local addresses reserved until new settings apply.
  Removing a held-down neighbor clears its hold even after a failed rebuild.
- A failed apply, abort or missed confirmation preserves disabled dynamic
  members and their prefix-limit countdowns. A narrower trial range cannot
  take a wider range's saved drain, route refresh or export retry. The first
  matching reconnect after rollback gets any requests still saved.
- A temporary static deletion also preserves those requests. A committed
  removal or failed replacement ends them. A crash-latched member respects
  a cleared drain and no longer holds a slot after its range goes away.
- Named pipes in place of state files no longer block startup. The log and
  `rustbgpd --release-core-isolation` give recovery steps for a damaged
  EVPN receipt.
