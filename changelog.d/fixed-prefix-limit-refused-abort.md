### Fixed

- If saving an aborted configuration change failed, a prefix limit could
  leave a neighbor stopped under settings that no longer applied. A stop
  during the abort now follows the limit and restart interval of the
  configuration that remains in force. The abort does not start a neighbor
  again if, during the transaction, an operator had enabled it or a limit had
  already stopped it. Without a restart interval, such a neighbor stays stopped
  until `rbgp neighbor PEER enable`. An operator disable still wins.
