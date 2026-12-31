### Fixed

- The RTR client removes expired cache data without losing the scheduled
  reconnect attempt. A cache that recovers at expiry no longer has to wait
  another retry interval (10 minutes by default) to restore validation.
  The client also drops that cache's data when an IPv4 or IPv6 Prefix PDU
  declares a length above 65,535 octets, as it does for other wrong lengths.
