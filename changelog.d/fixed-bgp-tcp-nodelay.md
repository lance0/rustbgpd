### Fixed

- BGP sessions now enable `TCP_NODELAY` on both actively opened and passively
  accepted connections, eliminating ~40 ms Nagle + delayed-ACK stalls on small
  UPDATE and End-of-RIB messages while preserving bulk write coalescing.
