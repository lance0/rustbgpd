### Upgrade notes

- **`AddEvpnRoute` and `DeleteEvpnRoute` now refuse the daemon's own EVPN
  routes:** adding or deleting through `InjectionService.AddEvpnRoute` or
  `InjectionService.DeleteEvpnRoute` at a route key that the daemon itself
  originates now returns `FAILED_PRECONDITION` and changes nothing, instead of
  overwriting or withdrawing the daemon's route. If the daemon later originates
  a route at a key a client added earlier, the daemon's route replaces it and
  the replaced API route does not come back when the daemon later withdraws its
  route; the client must add it again. Clients that previously used
  `DeleteEvpnRoute` to suppress or replace one of the daemon's own EVPN routes
  must manage it through the EVPN configuration or runtime surfaces instead
  ([API reference](../docs/reference/api.md#withdraw-an-evpn-route)).
