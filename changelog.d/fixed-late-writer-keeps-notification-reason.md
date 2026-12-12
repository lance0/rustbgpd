### Fixed
- A neighbor's last error now keeps the NOTIFICATION reason (sent or
  received) instead of being replaced by a write or read error that arrives
  afterwards on the same connection. A genuine transport failure on a new
  connection still updates the last error.
