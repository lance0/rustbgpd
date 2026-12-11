### Fixed

- FlowSpec wire decoding now rejects multi-octet DSCP (type 11) and IPv4 fragment (type 12) operands as malformed (RFC 8955 §4.2.2.11, §4.2.2.12), masks unused DSCP upper bits (`& 0x3f`) and IPv4 fragment reserved bits (`& 0x0f`) on decode, and always encodes types 11 and 12 as single-octet operands with reserved bits cleared.
