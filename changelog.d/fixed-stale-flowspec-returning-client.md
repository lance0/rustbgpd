### Fixed

- A removed FlowSpec rule no longer stays at a client whose session drops and
  returns after a planned Graceful Restart. If an API-injected rule was
  deleted, or its lease expired, around the time the client was disconnected,
  rustbgpd did not send the withdrawal to the new session. A client with
  Graceful Restart then kept the rule until rustbgpd sent End-of-RIB: when
  startup route selection ended, at most the restart window
  (`gr_restart_time`, 120 seconds by default), or when the End-of-RIB grace
  window (`gr_eor_grace_time`) ended. The returning client now gets the
  withdrawal right after its first routes, for IPv4, IPv6 and VPN FlowSpec. A
  rule that is still injected is not withdrawn. Removed RTBH routes already
  had this protection.
