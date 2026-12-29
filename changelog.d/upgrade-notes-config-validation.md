### Upgrade notes

- Check your config file with the new binary before you upgrade:
  `rustbgpd --check FILE`. The daemon now refuses a peer group with
  `gr_eor_grace_time` above 4095, even if the group has no members or every
  member sets its own value. Lower or remove the value.
- The daemon now refuses `honor_blackhole = true` if a neighbor or dynamic
  range discards attribute code 8 (Communities). Remove 8 from
  `discard_path_attributes`, also in the peer group.
- If you check config files with the JSON Schema, use the one from this
  release. It now rejects values that the daemon already refused:
  `remote_asn = 0` on a static neighbor, an empty `member_vnis` or a VNI
  outside 1 to 16777215 on an Ethernet segment, and codes that
  `discard_path_attributes` cannot discard. A dynamic range can still use
  `remote_asn = 0` as a wildcard.
- Do not give the kernel table of a running `[[fib_tables]]` entry to a new
  `[[evpn_ip_vrfs]]` entry in one live step. SIGHUP refuses that handoff:
  both could write to the same table. Move or remove the FIB entry in one
  reload, then add the IP-VRF in the next one. If the daemon started without
  an IP-VRF, SIGHUP can move the FIB entry and stage the first IP-VRF for
  restart in the same reload.
- SIGHUP also refuses an edit that conflicts with a setting that keeps its
  running value until a restart. For example, a FIB entry cannot take the table
  of an IP-VRF whose own change needs a restart, and you cannot discard code 8
  while `honor_blackhole` stays on until a restart. Make both changes with a
  restart. `rustbgpd --diff` and `rbgp config plan` show these conflicts.
- If an edit also changes `global.asn`, both previews now use the running ASN
  for EVPN changes and new neighbors with `remote_asn = "internal"`, as SIGHUP
  does. If `install_blackhole_discard` is off, they show that `honor_blackhole`
  changes at once while a changed discard limit waits for a restart.
