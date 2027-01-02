### Fixed

- A client in an update group no longer stays marked as blocking when it is
  exactly at its outbound prefix limit and the withheld route goes away. The
  `BgpOutboundPrefixBlocking` alert and the `rbgp doctor` failure stayed on
  although the client had every route. For a client outside a group, a Route
  Refresh that withholds nothing ends the mark as well.
