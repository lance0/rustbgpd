### Upgrade notes

- On sessions with `role = "route_server_client"` or `"rs-client"`, routes
  previously accepted with another ASN in OTC can disappear after upgrade,
  even if the server advertises no Role. Check `rbgp rib received PEER
  --rejected` for `otc_route_leak` with detail `ingress_rs_mismatch`.
  Unicast routes without OTC still get the server's ASN on import.
