### Fixed

- A client that shares an update group could receive a withdrawal for a
  route its encoder had refused and it was never sent, when an export-policy
  reload removed that route for the whole group or from the client's own
  lane in one batch. The batch now keeps withdrawals to the routes each
  client actually received.
