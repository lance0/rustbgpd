### Upgrade notes

- The daemon now closes some gRPC connections over TCP that it used to keep.
  Unix sockets are unchanged.
  - A remote client that is suspended or cut off for longer than about 50
    seconds loses its streams, and must reconnect as after a daemon restart. A
    stream that is only idle stays open.
  - An `rbgp watch` over TCP ends when its output is blocked that long, for
    example in a paused pager. Write to a file, or use the Unix socket.
  - A connection that does not start HTTP/2 within 10 seconds is closed. gRPC
    clients do this by themselves; a port check or a tunnel that opens
    connections in advance may not.
