### Fixed

- With RFC 9117 validation enabled, a replacement FlowSpec rule could stay
  infeasible when its covering unicast route changed immediately afterward.
  The RIB now rechecks the replacement and can select and advertise it
  without another FlowSpec update.
