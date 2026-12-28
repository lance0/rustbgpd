### Changed

- Route-reflector clients with both unicast and VPN routes now get their first
  unicast table in pages, so other neighbors are served in between. This
  applies from 10,000 unicast routes to clients in an update group that get one
  best path per prefix. VPN routes go first, in one step. With RT-Constrain,
  its routes go before them, and only VPN routes that the client asked for are
  sent.
- Such a client still gets its whole first table in one step if one of its
  families may have to wait after a daemon restart. If routes change faster
  than the pages go out, the rest goes out in one step. So does a later resend
  after the client falls behind.
