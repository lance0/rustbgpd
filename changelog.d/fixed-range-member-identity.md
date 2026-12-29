### Fixed

- In a neighbor range that accepts any AS, a speaker with another AS no longer
  gets the retained routes and counters of the last neighbor at its address.
  This could happen when it connected while that neighbor's session was opening
  or restarting. The daemon now refuses such a connection with Bad Peer AS or
  closes it with Cease 6/7, and the speaker's next one starts as a new neighbor.
- A range member that reconnects and loses the new session at once, while a
  further connection already waits, keeps its counters and stays retained until
  its stale routes end. Before, its flap and update counts could start again at
  0, and the daemon could keep the old neighbor's internal state until a restart.
- Disabling a range member now holds also when another AS has just connected
  from its address.
