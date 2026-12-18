### Fixed

- Debug builds no longer overflow the thread stack while lexing a `.rpol`
  policy source containing a long run of `#` comments. A debug daemon or test
  thread could abort on a policy file or API-submitted policy source with a
  few thousand consecutive comment lines; the lexer now iterates over skipped
  whitespace and comments instead of recursing once per match. Release builds
  were unaffected at tested sizes.
