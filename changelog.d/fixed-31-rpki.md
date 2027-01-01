### Fixed

- VRP and ASPA changes from one transfer apply as one pair and reach busy
  sessions. `retain_pre_policy` rechecks kept routes even with
  `local_revalidation` off and Route Refresh available. Local replay works
  even if enabled late on a single-family peer. Neither negotiated unicast
  family may have gaps other than routes withheld by a received-prefix limit.
  Those routes need reannouncement.
- Serial updates count retained VRPs and ASPA providers, not repeats. RTR uses
  TCP keepalives and expires data before querying without losing a scheduled
  retry (default interval 10 minutes). A refused incremental update, No Data
  Available or changed Serial Notify session ID forces a full retry across
  reconnects.
- With v2 data, only Unsupported Protocol Version forces v1. The fallback log
  names the error. Code 10 preserves data. A conflicting session ID in an
  unsolicited or duplicate response, or a corrupt Prefix PDU (even over
  65,535 octets), clears it. A v2 full-table withdrawal gets code 0; versions
  above 2 after negotiation get 8. See [RTR
  behavior](../docs/reference/aspa-conformance.md#changes-in-8210bis-32).
