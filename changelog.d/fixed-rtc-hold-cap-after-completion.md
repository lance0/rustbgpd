### Fixed

- During a graceful restart with route-selection deferral, a peer that had
  already sent its RT-Constrain End-of-RIB no longer receives an empty
  VPN/EVPN End-of-RIB at the 60-second RT-Constrain hold cap while our
  RT-Constrain selection is still deferred. A GR helper peer treated that
  marker as the end of our table and removed the VPN/EVPN routes it had kept
  from us until the deferral released. The marker now follows the routes the
  released RT-Constrain selection admits; the Selection_Deferral_Timer still
  bounds the wait, and a peer that never sends its RT-Constrain End-of-RIB is
  still released at the cap.
