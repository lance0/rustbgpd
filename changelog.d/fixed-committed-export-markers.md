### Fixed

- If a committed unicast route or FlowSpec withdrawal fails an internal
  encoding check, or the bulk writer cannot encode or account for a frame,
  rustbgpd closes the session instead of marking an incomplete table as
  complete. No known production case triggers these failures. Negotiated
  capability filters still omit unsupported routes without a reset.
