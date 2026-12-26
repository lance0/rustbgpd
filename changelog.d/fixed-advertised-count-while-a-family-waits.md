### Fixed

- After a restart, while one address family still waited, a client without a
  sent-route record could show the advertised route count of its whole update
  group, with routes of the waiting family that it was not sent. A new, changed
  or withdrawn route of the released family was enough, and so was a VPN route.
  The count in metrics, the API and the CLI now follows such changes. It can
  still be wrong for some clients; see the
  [known issues](../docs/reference/known-issues.md).
