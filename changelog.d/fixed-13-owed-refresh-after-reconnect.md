### Fixed

- Reconnecting between import policy installation and refresh request no
  longer breaks reload for peers without Route Refresh. They start on the new
  policy. Reloads leaving policy and its data unchanged no longer request
  another feed.
- If a connected peer still owes a refresh but neither request nor local
  replay is possible, those reloads warn with the peer address and continue.
  Unrelated rollbacks no longer reset that session.
