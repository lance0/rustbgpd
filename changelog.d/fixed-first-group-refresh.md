### Fixed

- Repeated large route refreshes could keep restarting a new peer's
  first single-best table build. After a fourth repair-log overflow for
  that session, the daemon builds and sends the table in one turn at a
  route-batch boundary. Other peers' updates and reads can wait for that
  turn. A waiting peer no longer misses every boundary when another peer
  is also waiting to join.
