### Changed

- After a planned restart, clients with both IPv4 and IPv6 unicast now share
  the record of sent routes for the second family that is released too, not
  only for the first. Before, each client noted the second family's routes
  itself, 32 bytes each. With a million routes per family, that passed the
  64 MiB limit for one client. The daemon then built the whole table for each
  client again in one step of about 5 seconds and sent it routes that it
  already had. Of the two shared lists, the limit for a client counts only the
  larger, and the 512 MiB limit for the daemon counts each once.
