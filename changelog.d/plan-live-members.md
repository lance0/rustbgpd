### Fixed

- Transaction plans now include registered dynamic and interface-only peers
  when projecting an export policy change or an unchanged group. Plans
  check whether the proposed configuration would readmit a dynamic peer
  and account for conditional advertisements on bound interfaces.
