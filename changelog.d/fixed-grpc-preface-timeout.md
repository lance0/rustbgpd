### Fixed

- The gRPC TCP listener closes connections that do not send the full HTTP/2
  preface within 10 seconds of accept or, for TLS, the end of the handshake.
  Previously a silent client could hold a connection open indefinitely.
  Unix sockets and established streams are unchanged.
