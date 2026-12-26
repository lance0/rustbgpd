### Changed

- The RIB uses less memory to track VPNv4 and VPNv6 routes advertised to
  individual receivers and update groups. Growing the route index no longer
  copies the stored routes.
