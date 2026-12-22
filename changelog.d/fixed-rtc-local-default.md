### Fixed

- A route reflector now keeps advertising its own RT-Constrain default
  (`/0`) when a peer sends a default with higher `LOCAL_PREF`. Previously,
  the reflector could withdraw its default from that peer and lose the
  peer's VPN routes while all BGP sessions stayed up.
