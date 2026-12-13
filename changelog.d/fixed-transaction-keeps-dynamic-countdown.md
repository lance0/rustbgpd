### Fixed

- A refused or failed config transaction no longer leaves a dynamic neighbor locked without its max-prefix restart countdown; a committed transaction still applies the new countdown.
