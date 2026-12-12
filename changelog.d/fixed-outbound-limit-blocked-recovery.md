### Fixed

- A recovering peer could keep stale routes if an outbound prefix limit blocked
  their replacements. When rustbgpd cannot identify what the peer holds, it
  now withdraws blocked replacements. Usage shows `unknown` if no reliable
  count survives, and returns to the admitted count after recovery.
