### Fixed

- When a reload resets an interface-only neighbor, the old session keeps its
  policy chains until the new session takes over. A route server could otherwise
  announce a route that both configurations denied by applying the new export
  policy with the old control-community settings.
