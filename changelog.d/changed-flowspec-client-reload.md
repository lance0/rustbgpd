### Changed

- Policy reloads and restores can now build unicast exports in pages for
  clients that also receive FlowSpec or VPN FlowSpec. The RIB applies the
  new policy to up to 1,024 selected rules per client in the last step.
  The time of that step grows with clients times rules: as an indication,
  64 clients with 1,024 rules each took 100 ms with a policy of 100
  community statements on a busy machine. Larger rule tables keep the
  per-client reload path, and so does a client that has not yet taken the
  rules of the previous reload from its queue.
