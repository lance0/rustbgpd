### Changed

- Several configuration and session diagnostics now name the cause:
  `route.as-path contains NAME` with a declared AS set reports that
  `contains` takes one AS and shows the loop form; Bad Peer AS and
  duplicate router ID logs and neighbor last-error text include the
  peer's value and the expected local value while NOTIFICATION bytes
  stay unchanged; `rbgp doctor` warns for an MD5-configured neighbor in
  Connect and points to `TcpExtTCPMD5Failure`; and an unknown neighbor
  key `route_server` suggests `route_server_client`. MD5 passwords are
  never printed.
