### Fixed

- If saving an aborted configuration change failed, a prefix limit could
  leave a neighbor stopped under settings that no longer applied. A stop
  during the abort now follows the limit and restart interval of the
  configuration that remains in force. An operator disable still wins.
