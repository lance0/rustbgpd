### Fixed

- A peer whose outbound route filter is refused for exceeding the entry limit
  no longer receives an unsolicited plain re-advertisement. A later plain
  ROUTE-REFRESH from the peer still uses the installed filter.
