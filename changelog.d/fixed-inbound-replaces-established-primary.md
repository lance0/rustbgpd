### Fixed

- An inbound connection no longer closes a session that has just reached
  Established. When a neighbor connected while its session was Idle, the
  daemon replaced that session with the new connection. If the session's own
  reconnect had meanwhile completed, the Established session was closed with
  Cease/7 (Connection Collision Resolution). RFC 4271 §6.8 says an
  Established connection wins, so it is now kept and the inbound connection
  is closed instead. A session that is too busy to say within 500 ms whether
  it has established is kept too.
  **Operator-visible:** a neighbor that connects just as the daemon redials
  it no longer goes down again right after it came up.
- A neighbor's second connection now takes over when its first one fails while
  the RIB is too busy to accept the first session's end. The daemon closed the
  second connection too, and the neighbor had to connect again.
