### Fixed

- VRP and ASPA changes from one transfer reach busy sessions together.
  `retain_pre_policy` rechecks even with `local_revalidation` off and Route
  Refresh available. Local replay works even if enabled late on one family.
  Reannounce routes withheld by received-prefix limits. Other gaps in
  either negotiated unicast family prevent local replay.
- RTR counts retained VRPs and ASPA providers, uses TCP keepalives and expires
  data before queries without losing scheduled retries (default 10 minutes).
  Refused increments, No Data Available and changed Serial Notify session IDs
  force full retries across reconnects. Only Unsupported Protocol Version
  forces v1 with v2 data. See [RTR errors](../docs/reference/aspa-conformance.md#changes-in-8210bis-32).
