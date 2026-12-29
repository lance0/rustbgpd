### Upgrade notes

- **Config file: check it before you upgrade.** Run `rustbgpd --check FILE` with
  the new binary. It now refuses these values, which loaded before:
  - A `grpc_tcp.token_file` or `grpc_uds.token_file` that is not one line of
    printable ASCII (tabs are allowed). Rewrite the file. `rbgp`, the MCP
    server, the GoBGP bridge and the birdwatcher adapter refuse it too.
  - `honor_blackhole = true` if a neighbor or dynamic range discards attribute
    code 8 (Communities). Remove 8 from `discard_path_attributes`, also in the
    peer group.
  - `gr_eor_grace_time` above 4095 in a peer group, even if no member uses it.
  - An interface name that Linux does not allow, for example with `/` or `:`, in
    `[[ethernet_segments]].interface`, `[evpn_core_isolation].uplinks` or the
    `interface` of an interface-only neighbor (now at most 15 bytes).
  - `originator_ip = "0.0.0.0"` or `"::"` in `[[ethernet_segments]]`, and
    `local_vtep_ip = "255.255.255.255"` in `[[evpn_instances]]`.
  - An `.rpol` policy that adds a negative or NaN FlowSpec rate:
    `add ext-community` values that start with `0x8006` or `0x800c`. Use rate 0
    only to discard all matching traffic. Received rates pass through unchanged.
- **Config file: other checks.**
  - A failed `.rpol` test fails `rustbgpd --check`. It blocks startup and reload
    only with `require_passing_tests = true`.
  - `rustbgpd --check --strict` can now exit 1 for a file that passed before. It
    warns about more settings that have no effect, and names the fix:
    - `max_prefix_action`, `max_prefix_warning_percent` and
      `max_prefix_restart_seconds` without an inbound limit;
    - `gr_restart_time` while `graceful_restart` is false;
    - Add-Path `send_max` and `receive_max` without the matching mode;
    - eBGP settings on iBGP sessions and route-server clients;
    - blackhole discard settings unless `honor_blackhole` and
      `install_blackhole_discard` are both true;
    - `multipath_relax` and `link_bandwidth_weighted` without a FIB table that
      allows more than one path;
    - `[inbound_admission]` limits while it is disabled, `[rpki]` record limits
      without a cache server, and `tls_expiry_warning_seconds` without a TLS
      listener.
  - If you check files with the JSON Schema, use the one from this release. It
    now also rejects `remote_asn = 0` on a static neighbor, an empty
    `member_vnis`, a VNI outside 1 to 16777215, and codes that
    `discard_path_attributes` cannot discard.
- **Reloads that are now refused, or need a restart.**
  - SIGHUP refuses to give the kernel table of a running `[[fib_tables]]` entry
    to a new `[[evpn_ip_vrfs]]` entry. Move or remove the FIB entry in one
    reload and add the IP-VRF in the next. If the daemon started without an
    IP-VRF, the first one waits for a restart, and one reload can do both.
  - SIGHUP refuses an edit that conflicts with a setting that keeps its running
    value until a restart. For example, you cannot discard code 8 while
    `honor_blackhole` stays on until then. Make both changes with a restart.
    `rustbgpd --diff` and `rbgp config plan` show the conflict.
  - Restart to enable the first TCP-AO key on an unauthenticated dynamic range.
    After SIGHUP alone it still accepts sessions without authentication, while
    its other edits apply. Do not remove its TTL security in the same edit.
  - Restart to change a dynamic range, or addresses in it, from TCP MD5 to
    TCP-AO. SIGHUP refuses the whole file. If the peer group sets
    `md5_password`, use another group for the range.
  - Change `remote_asn` of an existing dynamic range with SIGHUP, not
    `rbgp config apply`. It applies to future connections.
- **gRPC listener files.** After you change a listener's token or TLS paths,
  keep the old files until you restart.
  - If an old file is gone, SIGHUP applies your other edits, but no listener
    gets new credentials. The reload reports `known_partial` at
    `grpc_credentials.reload` and the log names the file. Restore it or restart.
    Before, every reload was refused.
  - A missing file that the new config names for an enabled listener still stops
    the reload, at `parse.preflight`. A certificate and key that do not match
    can fail later, at `grpc_credentials.reload`; the old credentials then stay.
    See
    [credential reloads](../docs/reference/operations.md#configuration-reload-sighup).
  - SIGHUP now accepts a listener change together with `[security.grpc.roles]`;
    both wait for a restart. It can also remove a gNMI dial-out target, or give
    it new valid TLS files, after the old files are gone.
