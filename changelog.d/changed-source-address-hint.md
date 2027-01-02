### Changed

- If an iBGP peer refuses or closes the connection before the first
  establishment and `local_address` is unset, `Last Error` names the
  chosen source address and the setting to change.
