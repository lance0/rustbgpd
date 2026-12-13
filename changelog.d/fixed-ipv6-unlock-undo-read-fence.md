### Fixed

- After an unclear failure or a failed restore of a peer-group or reload edit, operator reads now wait until the whole undo is over, including while it waits for the RIB between neighbors that get their IPv6 next hop back and while it restores interface-only neighbors' policies.
