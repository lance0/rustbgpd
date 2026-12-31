### Fixed

- Policy checks and reloads now reject cyclic or oversized `.rpol` `apply`
  chains before calculating how many ASNs they can prepend. If a file also
  exceeds the prepend limit, fix the earlier errors and check it again to
  see the prepend diagnostic.
