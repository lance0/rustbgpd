### Fixed

- `rustbgpd --diff`, `rbgp config diff` and `rbgp config plan` now list the
  first L2VNI, the first `advertise_svi_mac` and the first IP-VRF as
  restart-required. A reload refuses them on a daemon that started without one,
  but the preview called them hot-applied. The same holds for removing several
  IP-VRFs at once on a daemon without an L2VNI. `rbgp config diff` and
  `rbgp config plan` know what the running daemon started with.
- If SIGHUP would reject a file, `rustbgpd --diff` and `rbgp config diff` no
  longer list its changes as applied or count session resets beside the
  rejection. In JSON, `reload_applied` is then empty and the counts are zero.
  The exit code is 1, also where it was 0 because of a refused pinned setting.
- Writing out the default value of `dynamic_neighbor_limit`,
  `fast_external_failover`, `max_tier`, the `[global.unnumbered]` keys, the
  default gRPC socket, the RPKI record limits, the BMP `sys_name`,
  `recovery_delay_seconds` or `maximum_paths` no longer shows as a change or as
  a needed restart, in a preview and in a reload.
- Config load now refuses values that could never work: an interface name that
  Linux does not allow in `[[ethernet_segments]].interface`, in
  `[evpn_core_isolation].uplinks` or on an interface-only neighbor; the
  `originator_ip` `0.0.0.0` or `::`; and the `[[evpn_instances]].local_vtep_ip`
  `255.255.255.255`.
- Adding a dynamic range with MD5 or GTSM through the API is refused with the
  advice to reload the config file; it said to restart. The error for an empty
  BMP `monitor` list now also names `loc_rib`.
