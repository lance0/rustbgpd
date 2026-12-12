### Upgrade notes

- **`AddEvpnRoute` and `DeleteEvpnRoute` now refuse daemon-originated EVPN
  keys:** adding or deleting through `InjectionService.AddEvpnRoute` or
  `InjectionService.DeleteEvpnRoute` at an EVPN route key originated by the
  daemon itself now fails with `FAILED_PRECONDITION` and leaves the RIB
  unchanged, rather than overwriting or withdrawing the daemon's route.
  Clients that previously used `DeleteEvpnRoute` to suppress or replace a
  daemon-originated EVPN route must manage that route through the EVPN
  configuration or runtime surfaces instead
  ([API reference](../docs/reference/api.md#withdraw-an-evpn-route)).
