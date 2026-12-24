### Upgrade notes

- If you have narrowed or split a `[[dynamic_neighbors]]` range while its
  members were connected, a config transaction that changes session settings of
  their peer group now resets those members too, if the most specific range
  for their address still accepts them into the group. So does any change of the
  group's `discard_path_attributes`. Plan such changes for a maintenance window.
