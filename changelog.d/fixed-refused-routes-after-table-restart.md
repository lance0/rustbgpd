### Fixed

- When a client's paged first table or resend starts over, the record of each
  route that could not be sent to it and that is gone now ends, however many
  such routes there are. With more than 1,024 of them, old records could stay.
  The next failure to send such a route was then missing from
  `bgp_exact_export_rejections_total` and from the log.
