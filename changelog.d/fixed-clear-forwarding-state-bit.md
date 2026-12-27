### Fixed

- A neighbor that comes back within its graceful-restart time and says that
  its forwarding did not survive now loses its stale routes at once, as RFC
  4724 and RFC 9494 require. rustbgpd did not read the Forwarding State bit of
  the new OPEN, nor the F bit of long-lived graceful restart, and kept sending
  traffic to those routes until End-of-RIB or the
  [stale timer](../docs/reference/configuration.md#graceful-restart-rfc-4724).
  Each bit counts for its own phase and family. A large table usually
  leaves in pages, before anything that the new session sends is applied.
