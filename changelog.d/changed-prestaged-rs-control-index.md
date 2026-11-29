### Changed

- A clean export-policy reload whose members enforce RFC 7947 route-server
  control communities now builds the destination group's control index while
  the reload prepares the destination, before the transition fence. The first
  such member no longer indexes the whole table inside the fence, so unrelated
  route updates wait less during a large route-server reload.
