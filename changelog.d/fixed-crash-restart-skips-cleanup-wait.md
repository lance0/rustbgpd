### Fixed

- A session task that crashed while a reload turned its interface into an
  interface-only neighbor's no longer stalls the peer manager. Its
  replacement waited for room in a full RIB mailbox when cleanup of an
  earlier interface-only neighbor on that interface was still deferred;
  the crash handler now restarts the session without that wait.
