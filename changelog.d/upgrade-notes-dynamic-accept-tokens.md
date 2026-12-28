### Upgrade notes

- Each inbound connection that may replace an Established dynamic neighbor
  after Graceful Restart now spends a dynamic-neighbor admission token. Before,
  a connection beside a pending candidate did not. Check the dynamic-neighbor
  accept-rate settings for restarting or reconnecting members.
