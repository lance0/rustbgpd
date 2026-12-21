### Fixed

- A ROUTE-REFRESH during FlowSpec catch-up could delay readiness checks until
  the router had copied every remaining rule. It now checks for pending
  readiness requests every 1,024 rules, including for VPN FlowSpec.
