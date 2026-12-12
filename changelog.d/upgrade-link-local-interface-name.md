### Upgrade notes

- An `interface` that no lookup can find on an IPv6 link-local neighbor (longer
  than 15 bytes, containing `/`, or `.` or `..`) is now a configuration error
  that stops startup; before, a neighbor without BFD waited for it forever. Run
  the new `rustbgpd --check` on the configuration before upgrading and correct
  the name it reports.
