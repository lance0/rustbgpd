### Fixed

- FlowSpec RFC 9117 validation now compares the AS paths as received, before import policy prepends, so a local prepend no longer makes an infeasible rule feasible or a feasible rule fail.
