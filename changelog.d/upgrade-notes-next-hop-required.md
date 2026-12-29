### Upgrade notes

- An iBGP peer that announces IPv4 routes without NEXT_HOP loses those routes.
  rustbgpd logs the UPDATE as treat-as-withdraw and counts it in
  `bgp_update_malformed_causes_total` with reason `missing_well_known`. The
  session stays up. FRR, BIRD and OpenBGPD send NEXT_HOP with these routes.
