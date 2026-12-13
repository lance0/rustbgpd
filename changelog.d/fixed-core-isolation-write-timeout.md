### Fixed

- Core isolation now requires a positive kernel acknowledgement before treating
  a link admin-state write as done; a lost reply or ended connection is read
  back instead. A member whose take-down is still unconfirmed is retried, a
  later raise is not fought once the member is seen down in its bond, and a
  closed link subscription is reopened without a daemon restart.
