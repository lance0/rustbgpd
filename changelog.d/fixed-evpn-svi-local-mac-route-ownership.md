### Fixed

- Gave EVPN SVI gateway MAC origination its own RIB ownership origin distinct
  from local-MAC origination so a handoff between a locally learned host and
  the bridge's own MAC no longer lets the departing task's delayed withdraw
  delete the new owner's Type 2 route, while keeping API-injected routes
  blocked from overwriting or deleting any daemon-originated route.
- Decremented the per-VNI `originated_local_macs_count` when an SVI withdraw
  receives `NotFound` and tracked counts per origin so displaced withdraws do
  not clear the surviving owner's count or leave stale counts behind.
