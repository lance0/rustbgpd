### Fixed

- When all unicast routes retained from a disconnected peer expire together,
  the RIB can withdraw them in pages rather than processing the whole table in
  one turn. Deleting a peer, moving it to a new endpoint, or replacing or
  failing back a session whose previous session no longer has an outbound
  writer uses the same pages. Paging does not shorten a grace period or
  discard routes refreshed before expiry. A deletion, endpoint change or new
  session takes effect only after the last withdrawal of the old routes.
