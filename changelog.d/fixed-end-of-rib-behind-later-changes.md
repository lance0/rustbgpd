### Fixed

- A client that joins a published update group no longer waits for later
  changes before it gets End-of-RIB. The marker now follows the table and the
  changes that were queued when the RIB had read the table once, or when
  another hold on that address family ended. Changes after that go out as
  ordinary updates (RFC 4724, section 2). Before, a client whose connection
  took changes more slowly than they arrived got no End-of-RIB until they
  slowed down.
