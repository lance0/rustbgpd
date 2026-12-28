---
name: Bug report
about: Report incorrect behavior
title: ''
labels: bug
assignees: ''
---

**Describe the bug**
A clear description of what went wrong.

**Support bundle**
Run `rbgp doctor --output ./support.tar.gz` during the incident, before a
restart or another reload. Give the UTC time and paste the relevant checks
from `manifest.json`. Review before posting: the archive can expose peer
identities, policy names, communities, prefixes, paths and free text. Keep
it private unless you can share all of it. Never post keys or credentials.

For a routing issue, include the affected family, source and destination
peers, and one example prefix with expected and observed attributes. For
unicast, include the redacted decision from
`rbgp rib --prefix PREFIX advertised PEER --explain` if available.

**To reproduce**
Steps to reproduce the behavior:
1. Minimal config excerpt or before/after edit (redact sensitive fields):
2. Command or action taken:
3. Observed behavior:

**Expected behavior**
What you expected to happen.

**Environment**
- rustbgpd version (`rustbgpd --version` or git commit):
- OS and kernel version:
- Peer implementation and version (e.g., FRR 10.3.1):

**Logs**
Relevant log output (JSON structured logs from stdout). Redact peer addresses
and ASNs if needed.

**Additional context**
For a rejected reload, include the redacted error and line number from
`rbgp config last-reload`. If the daemon exited, include the service manager's
exit reason.
