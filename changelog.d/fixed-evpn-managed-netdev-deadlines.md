### Fixed

- Bounded Linux managed-device netlink writes and bridge VLAN confirmation reads with reply deadlines, retiring the request socket and stopping further writes in the same pass when a reply times out or the reply stream closes instead of hanging or treating a closed stream as success.
