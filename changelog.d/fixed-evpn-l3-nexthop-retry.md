### Fixed

- EVPN L3 prefixes are retried with backoff when another program removes
  their nexthop group or the group's members, instead of staying uninstalled
  until a restart or route change.
- A kernel error for one router MAC no longer holds back the other planned
  router-MAC installs in the same pass; a timeout or lost reply still ends it.
