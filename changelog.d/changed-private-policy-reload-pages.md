### Changed

- An export-policy change to a client without an update group (a policy that
  reads the client's address, ASN, peer group or neighbor set, Add-Path send,
  an `orr_vantage`, or conditional advertisements) now reaches its unicast routes in small steps from 10,000
  routes. Before, each client was one step, and other neighbors and `rbgp`
  waited for it: about 0.65 s with 400,000 IPv4 routes in a test, and 1.7 s with
  Add-Path. The longest step is now 21 to 22 ms in the same test. The
  routes that the client ends with are as before.
  The first tables of such clients, whose steps are now sent together, need 2
  to 4 percent more memory at their peak in that test, because the allocator
  keeps the larger freed buffers for a while.
  Other work that the RIB does in steps now also lets waiting updates and reads
  in after 20 ms, not 25 ms. That makes the reload of a large update group 2 to
  3 percent longer (about 20 ms for 700 clients with 400,400 routes), and the
  longest pause that a typical client sees in it 13 to 17 percent shorter.
  **Operator-visible:** the reload replies before these steps are done. Until
  then, such a client can still hold routes that the new policy denies. The
  clients go one after the other: with 16 of them, 400,000 IPv4 routes and
  1,000 route changes per second, the last one was done after about 10 s (14 s
  before). `rbgp config last-reload` reports `converging` and
  `rbgp neighbor` shows the outbound resync as pending. Such a client's
  ROUTE-REFRESH is answered after its steps and those of the clients ahead.
  A client with an outbound prefix limit still takes one step. See
  [RIB lifecycle](../docs/reference/rib-lifecycle.md#policy-or-config-change).
