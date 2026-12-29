### Fixed

- If the daemon cannot write its config file, the error names the directory to
  fix. For an existing tarball or source install, run
  `sudo chown rustbgpd:rustbgpd /etc/rustbgpd`. The first rewrite drops comments
  and sets mode `0600`; keep an annotated copy.
- `rbgp reload` and `rbgp config last-reload` say why the config file did not
  load. Config errors name the setting, table and position, and hide source
  lines that can hold secrets.
- If SIGHUP would reject a file, `rustbgpd --diff` and `rbgp config diff` list
  no changes as applied and exit 1, also where they exited 0 before.
- If the daemon started without an L2VNI, `advertise_svi_mac` or IP-VRF, adding
  the first one no longer makes the reload fail. The other edits apply, and
  previews and the reload report a pending restart for the EVPN tables.
- Previews show TCP-AO rotations as SIGHUP changes. Writing out a default value
  no longer counts as a change, nor does an empty `[bmp]`, `[rpki]` or
  `[gnmi_dialout]` table, and `worker_threads = 0` equals leaving it out.
- Previews no longer list every neighbor as `import policy resolved differently`
  when an `.rpol` edit only renumbers its sets.
- If the daemon stops before you confirm an apply, the next start saves the
  unconfirmed config as `<config>.unconfirmed-<16 hex digits>`, now also after a
  power loss. A leftover `commit-confirm-v3-prior.toml` no longer blocks later
  confirmed applies.
- A failed reload no longer leaves a neighbor's `max_prefixes_out_ipv4_unicast`
  and `max_prefixes_out_ipv6_unicast` active for another neighbor at its
  address. Live sessions keep the limits of a failed reload until they restart;
  look for `bucket="prefix_limit.activate"` in the log.
- Removing a held-down neighbor from the file clears its hold, also if replacing
  it had failed. After a rejected reload, conditional advertisements follow the
  restored config.
- `rbgp config history` shows who changed a neighbor, dynamic range, policy,
  neighbor set, policy chain, peer group or FIB table (`principal=`). Before,
  only config transactions had a name. Older entries stay `unknown`.
- Undoing a config transaction (failed apply, abort or missed confirmation)
  keeps what an operator set on dynamic neighbors: a disabled or latched peer of
  a removed range stays down with its prefix-limit countdown, and a saved
  graceful-shutdown request is no longer used up by a temporary range.
- A dynamic neighbor latched by repeated crashes no longer starts drained after
  the request was cleared, and no longer stays listed without a range.
- A refresh, export change or graceful shutdown that waits for a disconnected
  dynamic neighbor survives an undone config transaction that had deleted a
  static neighbor at its address. It ends if a reload removes that static
  neighbor, also if replacing it had failed.
- A named pipe in place of a state file no longer blocks startup. A damaged EVPN
  core-isolation receipt now gives the recovery step in the log and in
  `rustbgpd --release-core-isolation`.
