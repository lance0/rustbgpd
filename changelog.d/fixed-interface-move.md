### Fixed

- When an interface name moves to another port, an inbound connection from
  the same link-local address can no longer keep the old interface-only
  session alive. The neighbor learns the address on the new port before
  dialing it there. Static link-local neighbors still follow the name.
