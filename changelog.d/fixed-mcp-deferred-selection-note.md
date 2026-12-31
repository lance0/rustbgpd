### Fixed

- The MCP EVPN `explain_route` selection note no longer calls `selection_best`
  the fresh winner when deferred selection has no fresh candidate. It now says
  no candidate was selected for the query.
