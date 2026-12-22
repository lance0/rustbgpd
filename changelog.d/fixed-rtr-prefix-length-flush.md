### Fixed

- RTR clients now treat an IPv4 or IPv6 Prefix PDU whose length is not the
  fixed 20 or 32 octets as fatal corrupt Prefix data (Error Code 0) on both
  v1 and v2 sessions: the held VRPs and ASPAs are flushed and the next query
  is a Reset Query. Corrupt non-Prefix PDUs keep their documented retention.
