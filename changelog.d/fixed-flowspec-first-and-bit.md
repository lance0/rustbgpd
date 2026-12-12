### Fixed
- FlowSpec now treats the first numeric or bitmask operator's AND bit as unset on decode and never emits it on encode, as RFC 8955 requires. Rules that differ only in that bit are one route key, so withdrawing one source no longer removes a rule another source still advertises.
