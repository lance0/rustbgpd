### Fixed

- Strict BFD could let a neighbor keep dialing while BFD was down. This took
  a session with a full command queue, BFD going up, down and up again, and
  an operator's enable before the session had taken those commands. The next
  BFD Down then did not reach the session. It is now sent.
