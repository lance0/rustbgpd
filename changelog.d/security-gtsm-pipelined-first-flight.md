### Security

- Inbound GTSM (`ttl_security = true`, RFC 5082) sessions now hold their TCP
  read arm closed until Linux `TCP_INFO.tcpi_bytes_acked` (Linux >= 4.2)
  advances across the daemon's outbound `OPEN`. Previously, because
  `IP_MINTTL` / `IPV6_MINHOPCOUNT` is installed on the accepted child socket
  after `accept()`, a peer beyond `ttl_security_hops` that pipelined
  `OPEN + KEEPALIVE + UPDATE` into the kernel accept queue before `setsockopt()`
  could reach `Established` and import routes before the hop-count filter took
  effect. With the OPEN-ACK gate, zero pipelined bytes are read or parsed until
  an ACK from the peer passes the child socket's hop-count floor, and stalled
  unverified connections are torn down by the existing `OpenSent` Hold timer
  without probing unread input.
