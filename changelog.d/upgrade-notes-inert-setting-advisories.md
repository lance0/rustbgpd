### Upgrade notes

- `rustbgpd --check` now warns about more settings that cannot take effect, and
  `--check --strict` exits 1 for them, so a file that passed strict before can
  fail now. New are `max_prefix_action`, `max_prefix_warning_percent`, and
  `max_prefix_restart_seconds` without an inbound limit; `gr_restart_time`
  while `graceful_restart` is false; Add-Path `send_max` and `receive_max`
  without the matching mode; eBGP settings on iBGP sessions and route-server
  clients; `install_blackhole_discard` without `honor_blackhole`, and the
  discard limits without it; `multipath_relax` and `link_bandwidth_weighted`
  without a FIB table that allows more than one path; `[inbound_admission]`
  limits while it is disabled; `[rpki]` settings without a cache server; and
  `tls_expiry_warning_seconds` without a certificate. Each warning names the
  key and what to add or remove. A peer-group key is reported only when every
  peer that inherits it ignores it, which now also applies to the older
  Graceful Restart timer warning. A value equal to the default is not reported.
  Run the new `--check` before you upgrade.
