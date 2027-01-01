### Fixed

- A small route change from a quiet peer can now pass
  small replies from a busy peer during a table refresh.
  Updates from the same session or for the same prefix keep their order.
