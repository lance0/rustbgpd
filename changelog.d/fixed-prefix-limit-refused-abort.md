### Fixed

- If saving an aborted configuration change failed, a prefix limit could
  leave a neighbor stopped under settings that no longer applied. A stop
  during the abort now follows the limit and restart interval of the
  configuration that remains in force. A neighbor that an operator enabled, or
  that a limit had already stopped, during the transaction is not started again
  by this; without a restart interval it waits for an enable. An operator
  disable still wins.
