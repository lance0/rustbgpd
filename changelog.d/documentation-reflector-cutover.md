### Documentation

- The [reflector recipe](../docs/cookbook/route-reflector.md#shadow-trial)
  explains what to restore after importing a configuration and how to
  [test loss of a next hop](../docs/cookbook/route-reflector.md#prepare-for-the-failure-of-an-exit)
  while BGP stays up. The [VPN recipe](../docs/cookbook/l3vpn-route-reflector.md#failure-modes)
  covers missing routes during a shadow trial. The [pair runbook](../docs/cookbook/rr-pair-day2.md#draining-an-rr-for-maintenance)
  explains when dynamic clients can keep stale paths during maintenance.
- State that best-path selection does not check whether a next hop
  resolves (RFC 4271 §9.1.2.1), and what that means for the clients of
  two reflectors when an exit fails.
