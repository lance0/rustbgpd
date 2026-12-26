### Changed

- Policy reloads and restores can now build unicast exports in pages for
  clients that also receive FlowSpec or VPN FlowSpec. The RIB applies the
  new policy to up to 1,024 selected rules at commit. Larger rule tables
  keep the per-client reload path.
