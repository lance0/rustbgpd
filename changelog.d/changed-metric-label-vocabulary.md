### Changed

- The closed metric label vocabularies no longer list values the daemon never
  emits: `policy_context` is gone from
  `bgp_rib_stale_session_message_ignored_total{peer,kind}`, and `unsupported`
  is gone from `evpn_es_auto_esi_state{interface,state}`. Dashboards, alerts,
  and queries that selected either value no longer match anything.
