### Fixed

- A unicast route that a client could not be sent, for example because its
  UPDATE is too long, no longer counts as refused in three more cases: after an
  export policy change stopped it while a restart still held back the client's
  other address family; after its source replaced it with one whose SRv6
  service cannot be used while the client was behind; and after its source
  withdrew it while the client was getting its table in pages that then had to
  start over. The same now holds for a FlowSpec rule that an export policy or a
  community stops, and for a VPN route that its source replaces with one whose
  SRv6 service cannot be used.
  **Operator-visible:** if the route is offered again and still cannot be sent,
  `bgp_exact_export_rejections_total` counts it again.
