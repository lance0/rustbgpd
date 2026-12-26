### Fixed

- Connection-collision notifications (Cease/7) now count toward
  `bgp_messages_sent_total{type="notification"}` and neighbor message totals,
  as well as `bgp_notifications_sent_total`.
