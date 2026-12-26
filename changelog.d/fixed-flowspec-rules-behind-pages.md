### Fixed

- A client that gets its table in pages and reads more slowly than routes
  change now gets a changed FlowSpec rule between two pages. If its queue was
  full when the rule changed, the rule used to wait until the last page, which
  could be as long as the routes went on changing. A withdrawn rule could stay
  in effect on the client that long. In v0.90.3 this affected a client that
  negotiated FlowSpec next to IPv4 or IPv6 unicast and joined an existing
  update group while the RIB had no FlowSpec rule. Clients that keep a table
  of their own, such as those with Add-Path, were not affected.
