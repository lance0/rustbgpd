### Fixed

- A neighbor that is held down after a prefix-limit breach or repeated session
  crashes no longer keeps that hold when it is taken out of the config file
  after a failed replacement. If a reload removes such a neighbor to replace it
  and cannot add it again, the hold still stays while the file has the
  neighbor, so the corrected file brings it back disabled. A file without the
  neighbor now ends the hold, as an ordinary removal does. Before, a neighbor
  added later at the same address started disabled until an explicit enable or
  a daemon restart.
