### Changed

- When an iBGP neighbor refuses or closes a connection, the session has not
  been up yet and no `local_address` is set, `Last Error` names the source address
  that the system picked and the `local_address` setting. A router that peers
  with the daemon's loopback accepts no other address. The text in front of it
  is the same as before.
