### Fixed

- The `tcp_ao.algorithm` config error now lists the accepted
  algorithms from the transport parser itself instead of a duplicate
  hardcoded list, so the two can never disagree; if they ever had, the
  daemon would have panicked at load or accept time instead of
  rejecting the config. The rejection message text changed slightly:
  `unknown algorithm "x", expected one of: hmac(sha1), hmac(sha256),
  cmac(aes128)`. The `connect_retry_secs` default is also now defined
  once and shared by config resolution and the peer manager; no
  behavior changes.
