### Fixed

- EVPN now discards an in-flight `auto-lacp` bond read when a committed
  config removes and re-adds the bond. The replaced segment stays not ready
  until a probe reads the new bond, instead of briefly originating Type 1/4
  routes under the old ESI. Changes to other bonds no longer delay a
  withdrawal or a partner change on a bond that stayed configured.
