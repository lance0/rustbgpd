### Fixed

- Reloads and live policy edits no longer drop a conditional advertisement
  before the new export chain takes effect. A continuing neighbor could
  briefly receive a route that both configurations denied. Interface-only
  neighbors keep their old gate until the old session stops for a rebind.
