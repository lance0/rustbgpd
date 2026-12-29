# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_rbgp_global_optspecs
    string join \n s/addr= token-file= tls-ca= tls-cert= tls-key= tls-server-name= j/json json-version= json-lines no-color pager= h/help V/version
end

function __fish_rbgp_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_rbgp_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_rbgp_using_subcommand
    set -l cmd (__fish_rbgp_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c rbgp -n "__fish_rbgp_needs_command" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_needs_command" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_needs_command" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_needs_command" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_needs_command" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_needs_command" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_needs_command" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''
2\t''"
complete -c rbgp -n "__fish_rbgp_needs_command" -l pager -d 'Page complete human unicast RIB listings' -r -f -a "auto\t''
always\t''
never\t''"
complete -c rbgp -n "__fish_rbgp_needs_command" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_needs_command" -l json-lines -d 'Stream accepted unicast RIB routes as versioned JSON lines'
complete -c rbgp -n "__fish_rbgp_needs_command" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_needs_command" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_needs_command" -s V -l version -d 'Print version'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "global" -d 'Show daemon global configuration'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "config" -d 'Plan, apply, confirm, roll back, and inspect runtime configuration'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "reload" -d 'Reload the config file (SIGHUP) and wait for the reload\'s outcome'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "neighbor" -d 'Manage BGP neighbors'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "summary" -d 'Manage BGP neighbors'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "bfd" -d 'Inspect single-hop and multihop BFD sessions'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "rpki" -d 'Inspect RPKI caches and validate origins or AS paths'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "rib" -d 'Query and manage the RIB'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "topology" -d 'Show the RFC 9107 ORR topology graph derived from BGP-LS'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "orr" -d 'Show RFC 9107 ORR per-vantage status (resolution, SPF reach, peers)'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "diff" -d 'Compare live RIB views against an external snapshot (read-only)'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "flowspec" -d 'Manage FlowSpec routes'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "evpn" -d 'List, explain, inject, and withdraw EVPN routes; inspect VTEP state'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "watch" -d 'Watch route updates (streaming)'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "events" -d 'Show recent route update events'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "health" -d 'Check daemon health'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "doctor" -d 'Run red/green triage checks and write a redacted support bundle'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "metrics" -d 'Show Prometheus metrics'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "shutdown" -d 'Request daemon shutdown'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "prepare-restart" -d 'Prepare the daemon for a planned restart'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "mrt-dump" -d 'Trigger an on-demand MRT dump'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "gshut" -d 'Toggle the RFC 8326 GRACEFUL_SHUTDOWN community on outbound updates'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "top" -d 'Live TUI dashboard'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "policy" -d 'Manage policy definitions and import/export chains'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "neighbor-set" -d 'Manage named neighbor sets used by policy'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "peer-group" -d 'Manage peer groups and neighbor membership'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "dynamic-neighbor" -d 'Manage dynamic-neighbor prefix ranges'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "fib-table" -d 'Manage general unicast FIB export tables at runtime'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "completions" -d 'Generate shell completions'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "man" -d 'Print the rbgp man page (roff) to stdout'
complete -c rbgp -n "__fish_rbgp_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand global" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "diff" -d 'Diff a candidate TOML file or preview a retained rollback against the daemon\'s live runtime snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "plan" -d 'Validate and classify a candidate transaction without mutation'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "apply" -d 'Commit a previously planned candidate transaction'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "confirm" -d 'Confirm a pending confirmed config transaction'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "abort" -d 'Abort a pending confirmed config transaction and roll back immediately'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "status" -d 'Show pending or last confirmed-transaction lifecycle state'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "last-reload" -d 'Show the latest process-local SIGHUP outcome and bounded effect receipt'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "history" -d 'List retained config-history rows (newest first)'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "rollback" -d 'Roll back to an eligible config snapshot (Junos `rollback N`)'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "effective" -d 'Dump the daemon\'s effective running config (defaults resolved)'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "import" -d 'Import a BIRD 2/3 / FRR / GoBGP config into a rustbgpd config.toml'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and not __fish_seen_subcommand_from diff plan apply confirm abort status last-reload history rollback effective import help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -l history -d 'Preview rollback to retained history row N (>= 1), without applying' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from diff" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -l expected-runtime-snapshot-token -d 'Optional runtime snapshot token to check while planning' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from plan" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l expected-runtime-snapshot-token -d 'Runtime snapshot token returned by config plan' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l plan-token -d 'Ephemeral token returned by a streamed config plan' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l client-request-id -d 'Optional audit/correlation identifier' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l comment -d 'Optional human change note; not logged verbatim by the daemon' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l confirm-id -d 'Optional confirmed-commit handle; requires explicit confirm/abort' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l confirm-timeout -d 'Confirmed-commit timeout in seconds; daemon default is 600, max is 86400' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from apply" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from confirm" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from abort" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from status" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from last-reload" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from history" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l expected-runtime-snapshot-token -d 'Optional runtime snapshot token to guard against concurrent changes' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l client-request-id -d 'Optional audit/correlation identifier' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l comment -d 'Optional human change note; not logged verbatim by the daemon' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l confirm-id -d 'Optional confirmed-commit handle; requires explicit confirm/abort' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l confirm-timeout -d 'Confirmed-commit timeout in seconds; daemon default is 600, max is 86400' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from rollback" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from effective" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -l format -d 'Source format (default: auto-detect from content)' -r -f -a "bird\t''
frr\t''
gobgp\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -l out -d 'Write the translated config here (default: stdout; required with --json)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from import" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "diff" -d 'Diff a candidate TOML file or preview a retained rollback against the daemon\'s live runtime snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "plan" -d 'Validate and classify a candidate transaction without mutation'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "apply" -d 'Commit a previously planned candidate transaction'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "confirm" -d 'Confirm a pending confirmed config transaction'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "abort" -d 'Abort a pending confirmed config transaction and roll back immediately'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "status" -d 'Show pending or last confirmed-transaction lifecycle state'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "last-reload" -d 'Show the latest process-local SIGHUP outcome and bounded effect receipt'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "history" -d 'List retained config-history rows (newest first)'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "rollback" -d 'Roll back to an eligible config snapshot (Junos `rollback N`)'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "effective" -d 'Dump the daemon\'s effective running config (defaults resolved)'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "import" -d 'Import a BIRD 2/3 / FRR / GoBGP config into a rustbgpd config.toml'
complete -c rbgp -n "__fish_rbgp_using_subcommand config; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -l timeout -d 'Seconds the whole command may take, connecting included (1-3600)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand reload" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l compare -d 'Compare this peer\'s live update-group membership with another configured peer without exposing internal group identifiers' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l wide -d 'Append summary columns to the list: Source (static or dynamic), MsgRcvd, MsgSent, Flaps, RRC (route-reflector client), Slow (`!` marks a slow peer), and State/PfxRcd (prefix count when Established). Display-only; JSON is unaffected by --wide and may omit optional false healthy-state fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "add" -d 'Add a new neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "delete" -d 'Delete this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "enable" -d 'Enable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "disable" -d 'Disable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "reset" -d 'Reset this neighbor\'s session (static peers retry; dynamic peers reconnect inbound)'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "refresh-in" -d 'Re-apply import policy by requesting an inbound route refresh'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "refresh-out" -d 'Re-send this peer\'s current exportable outbound routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "replay-out" -d 'Replay this peer\'s negotiated IPv4/IPv6 unicast routes with terminal UPDATE EoRs'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "prefix-limits" -d 'Compare inbound prefix limits with current counts and suggest values'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l remote-asn -d 'Remote AS of the peer: a number, `external` (any AS but the local one) or `internal` (the local AS, shown by `rbgp global`)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l description -d 'Description' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l hold-time -d 'Hold time in seconds' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l min-hold-time -d 'Minimum hold time accepted from the peer (3..=65535)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l send-hold-time -d 'RFC 9687 send hold time in seconds (0 disables; must exceed the hold time; default: max(480, 2 x hold time))' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l max-prefixes -d 'Max prefix limit' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l peer-group -d 'Peer group to assign atomically when adding the neighbor' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l max-prefix-restart-seconds -d 'Restart delay after a max-prefix teardown (must be greater than zero)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l families -d 'Address families (comma-separated)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l required-families -d 'Families that must be negotiated (comma-separated)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l role -d 'Local BGP Role for RFC 9234 route-leak protection' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l add-path-send-max -d 'Max paths per prefix for Add-Path send' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l paths-limit-receive-max -d 'Experimental Paths-Limit preference for Add-Path receive families' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l route-server-client -d 'Enable transparent route-server client mode (eBGP only)'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l no-route-server-client -d 'Explicitly disable inherited transparent route-server client mode'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l per-client-best -d 'RFC 7947 per-client best-path (path-hiding mitigation); effective route-server-client mode is validated by the daemon'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l no-per-client-best -d 'Explicitly disable inherited per-client best-path'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l strict-role -d 'Require the peer to advertise a compatible BGP Role capability'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l no-strict-role -d 'Explicitly disable inherited strict-role enforcement'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l add-path-receive -d 'Enable Add-Path receive'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l add-path-send -d 'Enable Add-Path send'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l no-add-path -d 'Explicitly disable the complete inherited Add-Path block'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from enable" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -l reason -d 'Disable reason' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from disable" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -l reason -d 'Shutdown communication sent with the reset (RFC 9003)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from reset" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -s a -l family -d 'Address family to refresh' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-in" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from refresh-out" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from replay-out" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -l clients-yml -d 'Print the suggestions as arouteserver clients.yml entries'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from prefix-limits" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "add" -d 'Add a new neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "enable" -d 'Enable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "disable" -d 'Disable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "reset" -d 'Reset this neighbor\'s session (static peers retry; dynamic peers reconnect inbound)'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "refresh-in" -d 'Re-apply import policy by requesting an inbound route refresh'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "refresh-out" -d 'Re-send this peer\'s current exportable outbound routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "replay-out" -d 'Replay this peer\'s negotiated IPv4/IPv6 unicast routes with terminal UPDATE EoRs'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "prefix-limits" -d 'Compare inbound prefix limits with current counts and suggest values'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l compare -d 'Compare this peer\'s live update-group membership with another configured peer without exposing internal group identifiers' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l wide -d 'Append summary columns to the list: Source (static or dynamic), MsgRcvd, MsgSent, Flaps, RRC (route-reflector client), Slow (`!` marks a slow peer), and State/PfxRcd (prefix count when Established). Display-only; JSON is unaffected by --wide and may omit optional false healthy-state fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "add" -d 'Add a new neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "delete" -d 'Delete this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "enable" -d 'Enable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "disable" -d 'Disable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "reset" -d 'Reset this neighbor\'s session (static peers retry; dynamic peers reconnect inbound)'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "refresh-in" -d 'Re-apply import policy by requesting an inbound route refresh'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "refresh-out" -d 'Re-send this peer\'s current exportable outbound routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "replay-out" -d 'Replay this peer\'s negotiated IPv4/IPv6 unicast routes with terminal UPDATE EoRs'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "prefix-limits" -d 'Compare inbound prefix limits with current counts and suggest values'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and not __fish_seen_subcommand_from add delete enable disable reset refresh-in refresh-out replay-out prefix-limits help" -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l remote-asn -d 'Remote AS of the peer: a number, `external` (any AS but the local one) or `internal` (the local AS, shown by `rbgp global`)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l description -d 'Description' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l hold-time -d 'Hold time in seconds' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l min-hold-time -d 'Minimum hold time accepted from the peer (3..=65535)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l send-hold-time -d 'RFC 9687 send hold time in seconds (0 disables; must exceed the hold time; default: max(480, 2 x hold time))' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l max-prefixes -d 'Max prefix limit' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l peer-group -d 'Peer group to assign atomically when adding the neighbor' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l max-prefix-restart-seconds -d 'Restart delay after a max-prefix teardown (must be greater than zero)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l families -d 'Address families (comma-separated)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l required-families -d 'Families that must be negotiated (comma-separated)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l role -d 'Local BGP Role for RFC 9234 route-leak protection' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l add-path-send-max -d 'Max paths per prefix for Add-Path send' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l paths-limit-receive-max -d 'Experimental Paths-Limit preference for Add-Path receive families' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l route-server-client -d 'Enable transparent route-server client mode (eBGP only)'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l no-route-server-client -d 'Explicitly disable inherited transparent route-server client mode'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l per-client-best -d 'RFC 7947 per-client best-path (path-hiding mitigation); effective route-server-client mode is validated by the daemon'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l no-per-client-best -d 'Explicitly disable inherited per-client best-path'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l strict-role -d 'Require the peer to advertise a compatible BGP Role capability'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l no-strict-role -d 'Explicitly disable inherited strict-role enforcement'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l add-path-receive -d 'Enable Add-Path receive'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l add-path-send -d 'Enable Add-Path send'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l no-add-path -d 'Explicitly disable the complete inherited Add-Path block'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from enable" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -l reason -d 'Disable reason' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from disable" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -l reason -d 'Shutdown communication sent with the reset (RFC 9003)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from reset" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -s a -l family -d 'Address family to refresh' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-in" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from refresh-out" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from replay-out" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -l clients-yml -d 'Print the suggestions as arouteserver clients.yml entries'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from prefix-limits" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "add" -d 'Add a new neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "enable" -d 'Enable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "disable" -d 'Disable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "reset" -d 'Reset this neighbor\'s session (static peers retry; dynamic peers reconnect inbound)'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "refresh-in" -d 'Re-apply import policy by requesting an inbound route refresh'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "refresh-out" -d 'Re-send this peer\'s current exportable outbound routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "replay-out" -d 'Replay this peer\'s negotiated IPv4/IPv6 unicast routes with terminal UPDATE EoRs'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "prefix-limits" -d 'Compare inbound prefix limits with current counts and suggest values'
complete -c rbgp -n "__fish_rbgp_using_subcommand summary; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -f -a "show" -d 'Show a single BFD session by peer address'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and not __fish_seen_subcommand_from show help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from show" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from help" -f -a "show" -d 'Show a single BFD session by peer address'
complete -c rbgp -n "__fish_rbgp_using_subcommand bfd; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -f -a "aspa" -d 'Look up one customer\'s merged ASPA provider set'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -f -a "verify-path" -d 'Verify a literal effective AS_PATH for hypothetical eBGP unicast ingress'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -f -a "caches" -d 'List configured RTR caches and accepted validation epochs'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -f -a "validate" -d 'Validate one CIDR prefix and origin ASN'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and not __fish_seen_subcommand_from aspa verify-path caches validate help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from aspa" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l neighbor-asn -d 'Effective neighbor ASN (never inferred from the path)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l role -d 'Local receiving role; none selects unconfigured-role upstream behavior' -r -f -a "none\t''
provider\t''
customer\t''
peer\t''
route_server\t''
route_server_client\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from verify-path" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from caches" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from validate" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from help" -f -a "aspa" -d 'Look up one customer\'s merged ASPA provider set'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from help" -f -a "verify-path" -d 'Verify a literal effective AS_PATH for hypothetical eBGP unicast ingress'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from help" -f -a "caches" -d 'List configured RTR caches and accepted validation epochs'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from help" -f -a "validate" -d 'Validate one CIDR prefix and origin ASN'
complete -c rbgp -n "__fish_rbgp_using_subcommand rpki; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -s a -l family -d 'Address family filter (ipv4_unicast, ipv6_unicast)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -s p -l prefix -d 'Prefix filter (e.g., 10.0.0.0/24)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l explain-peer -d 'Scope --explain to a specific peer\'s Add-Path send view. When set, candidates are filtered by the peer\'s export gates and policy, and the paths within the peer\'s Add-Path send limit are tagged with their outbound path ID. Omit for the global Loc-RIB view' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l origin-asn -d 'Filter by origin ASN (last ASN in AS_PATH; 0 is rejected)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -s c -l community -d 'Filter by community (e.g., 65001:100 or BLACKHOLE); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l large-community -d 'Filter by large community (e.g., 65001:100:200); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l rpki-state -d 'Filter by recorded RPKI verdict' -r -f -a "valid\t''
invalid\t''
not_found\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l aspa-state -d 'Filter by recorded ASPA verdict' -r -f -a "valid\t''
invalid\t''
unknown\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l as-path-contains -d 'Filter by exact ASN membership in the represented AS path' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l limit -d 'Return at most this many routes without walking the full table (1-1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l page-token -d 'Continue a --limit listing from the next-page token a previous page printed' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l pager -d 'Page complete human unicast RIB listings' -r -f -a "auto\t''
always\t''
never\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -s l -l longer -d 'Show longer (more specific) prefixes matching --prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l explain -d 'Show why the best route was selected (requires --prefix)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l count -d 'Print only the number of matching best, received, or advertised routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l age -d 'Append the original route receive age to best, received, or advertised rows'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l json-lines -d 'Stream accepted unicast RIB routes as versioned JSON lines'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "lookup" -d 'Find the longest-prefix match in the global best-route table'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "received" -d 'Show received routes from a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "recv" -d 'Show received routes from a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "advertised" -d 'Show advertised routes to a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "sent" -d 'Show advertised routes to a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "blackholes" -d 'Show RFC 7999 BLACKHOLE discard install status'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "fib" -d 'Show general unicast FIB route install status'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "bgpls" -d 'Show BGP-LS routes learned from peers (RFC 9552)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "bgp-ls" -d 'Show BGP-LS routes learned from peers (RFC 9552)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "vpn" -d 'Show VPNv4/VPNv6 best routes or a received/advertised view (RFC 4364/4659)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "labeled" -d 'Show labeled-unicast best routes or a received/advertised view (RFC 8277)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "rtc" -d 'Show RT-Constrain routes (RFC 4684, single IPv4 family)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "add" -d 'Inject a route'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "delete" -d 'Withdraw a route'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and not __fish_seen_subcommand_from lookup received recv advertised sent blackholes fib bgpls bgp-ls vpn labeled rtc add delete help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from lookup" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -s a -l family -d 'Address family filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l limit -d 'Return at most this many routes without walking the full table (1-1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -s p -l prefix -d 'Prefix filter (e.g., 10.0.0.0/24)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l origin-asn -d 'Filter by origin ASN (last ASN in AS_PATH; 0 is rejected)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -s c -l community -d 'Filter by community (e.g., 65001:100 or BLACKHOLE); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l large-community -d 'Filter by large community (e.g., 65001:100:200); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l rpki-state -d 'Filter by recorded RPKI verdict' -r -f -a "valid\t''
invalid\t''
not_found\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l aspa-state -d 'Filter by recorded ASPA verdict' -r -f -a "valid\t''
invalid\t''
unknown\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l as-path-contains -d 'Filter by exact ASN membership in the represented AS path' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l page-token -d 'Continue a --limit listing from the next-page token a previous page printed' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l pager -d 'Page complete human unicast RIB listings' -r -f -a "auto\t''
always\t''
never\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l count -d 'Print only the number of matching received routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l age -d 'Append the original route receive age'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l rejected -d 'Show the retained rejected routes with their reject reasons instead of the accepted Adj-RIB-In (the looking-glass filtered-route view; [policy.reject_retention])'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l pre-policy -d 'Show retained unicast routes before import policy, including rejects (requires retain_pre_policy). Human output streams pages. Discard partial output on error, or use --json to wait for all pages'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -s l -l longer -d 'Show longer (more specific) prefixes matching --prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l json-lines -d 'Stream accepted unicast RIB routes as versioned JSON lines'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from received" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -s a -l family -d 'Address family filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l limit -d 'Return at most this many routes without walking the full table (1-1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -s p -l prefix -d 'Prefix filter (e.g., 10.0.0.0/24)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l origin-asn -d 'Filter by origin ASN (last ASN in AS_PATH; 0 is rejected)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -s c -l community -d 'Filter by community (e.g., 65001:100 or BLACKHOLE); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l large-community -d 'Filter by large community (e.g., 65001:100:200); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l rpki-state -d 'Filter by recorded RPKI verdict' -r -f -a "valid\t''
invalid\t''
not_found\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l aspa-state -d 'Filter by recorded ASPA verdict' -r -f -a "valid\t''
invalid\t''
unknown\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l as-path-contains -d 'Filter by exact ASN membership in the represented AS path' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l page-token -d 'Continue a --limit listing from the next-page token a previous page printed' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l pager -d 'Page complete human unicast RIB listings' -r -f -a "auto\t''
always\t''
never\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l count -d 'Print only the number of matching received routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l age -d 'Append the original route receive age'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l rejected -d 'Show the retained rejected routes with their reject reasons instead of the accepted Adj-RIB-In (the looking-glass filtered-route view; [policy.reject_retention])'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l pre-policy -d 'Show retained unicast routes before import policy, including rejects (requires retain_pre_policy). Human output streams pages. Discard partial output on error, or use --json to wait for all pages'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -s l -l longer -d 'Show longer (more specific) prefixes matching --prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l json-lines -d 'Stream accepted unicast RIB routes as versioned JSON lines'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from recv" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -s a -l family -d 'Address family filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l rd -d 'Route Distinguisher ("asn:nn", "ip:nn", or 0x/0X plus 16 hex digits) - explain the VPNv4/VPNv6 export ladder for the (RD, prefix) identity, including the RFC 4684 RT-Constrain membership gate' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l source-peer -d 'Adj-RIB-In peer that supplied the exact Add-Path candidate to explain instead of the selected best candidate; must be paired with --source-path-id' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l source-path-id -d 'Inbound RFC 7911 path identifier of the exact source candidate; zero is valid and distinct from omitting the selector. Omitting both source flags explains only the selected best candidate' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l limit -d 'Return at most this many routes without walking the full table (1-1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -s p -l prefix -d 'Prefix filter (e.g., 10.0.0.0/24)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l origin-asn -d 'Filter by origin ASN (last ASN in AS_PATH; 0 is rejected)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -s c -l community -d 'Filter by community (e.g., 65001:100 or BLACKHOLE); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l large-community -d 'Filter by large community (e.g., 65001:100:200); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l rpki-state -d 'Filter by recorded RPKI verdict' -r -f -a "valid\t''
invalid\t''
not_found\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l aspa-state -d 'Filter by recorded ASPA verdict' -r -f -a "valid\t''
invalid\t''
unknown\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l as-path-contains -d 'Filter by exact ASN membership in the represented AS path' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l page-token -d 'Continue a --limit listing from the next-page token a previous page printed' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l pager -d 'Page complete human unicast RIB listings' -r -f -a "auto\t''
always\t''
never\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l count -d 'Print only the number of matching advertised routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l age -d 'Append the original route receive age'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l explain -d 'Explain whether this exact prefix would be advertised to the peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l labeled -d 'Explain the labeled-unicast (SAFI 4, RFC 8277) export ladder for the prefix instead of the plain unicast ladder'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -s l -l longer -d 'Show longer (more specific) prefixes matching --prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l json-lines -d 'Stream accepted unicast RIB routes as versioned JSON lines'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from advertised" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -s a -l family -d 'Address family filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l rd -d 'Route Distinguisher ("asn:nn", "ip:nn", or 0x/0X plus 16 hex digits) - explain the VPNv4/VPNv6 export ladder for the (RD, prefix) identity, including the RFC 4684 RT-Constrain membership gate' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l source-peer -d 'Adj-RIB-In peer that supplied the exact Add-Path candidate to explain instead of the selected best candidate; must be paired with --source-path-id' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l source-path-id -d 'Inbound RFC 7911 path identifier of the exact source candidate; zero is valid and distinct from omitting the selector. Omitting both source flags explains only the selected best candidate' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l limit -d 'Return at most this many routes without walking the full table (1-1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -s p -l prefix -d 'Prefix filter (e.g., 10.0.0.0/24)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l origin-asn -d 'Filter by origin ASN (last ASN in AS_PATH; 0 is rejected)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -s c -l community -d 'Filter by community (e.g., 65001:100 or BLACKHOLE); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l large-community -d 'Filter by large community (e.g., 65001:100:200); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l rpki-state -d 'Filter by recorded RPKI verdict' -r -f -a "valid\t''
invalid\t''
not_found\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l aspa-state -d 'Filter by recorded ASPA verdict' -r -f -a "valid\t''
invalid\t''
unknown\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l as-path-contains -d 'Filter by exact ASN membership in the represented AS path' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l page-token -d 'Continue a --limit listing from the next-page token a previous page printed' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l pager -d 'Page complete human unicast RIB listings' -r -f -a "auto\t''
always\t''
never\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l count -d 'Print only the number of matching advertised routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l age -d 'Append the original route receive age'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l explain -d 'Explain whether this exact prefix would be advertised to the peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l labeled -d 'Explain the labeled-unicast (SAFI 4, RFC 8277) export ladder for the prefix instead of the plain unicast ladder'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -s l -l longer -d 'Show longer (more specific) prefixes matching --prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l json-lines -d 'Stream accepted unicast RIB routes as versioned JSON lines'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from sent" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from blackholes" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l table -d 'FIB table-name filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l state -d 'FIB route state filter: installed, rejected, failed, unresolved' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l reason -d 'Exact reason-code filter, e.g. owned or route_limit_exceeded' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l prefix -d 'Exact prefix filter, e.g. 203.0.113.0/24' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l neighbor -d 'Source neighbor-address filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l limit -d 'Maximum FIB status rows in this page; omit for the full snapshot' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l page-token -d 'Page token returned by a previous FIB status page (requires --limit)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from fib" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -s a -l family -d 'BGP-LS family filter: linkstate (aliases bgpls, bgp_ls) or linkstate_vpn (aliases bgpls_vpn, bgp_ls_vpn)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l neighbor -d 'Neighbor IP address filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l nlri-type -d 'NLRI type filter (1..=65535; 1=node, 2=link, 3=IPv4 prefix, 4=IPv6 prefix)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgpls" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -s a -l family -d 'BGP-LS family filter: linkstate (aliases bgpls, bgp_ls) or linkstate_vpn (aliases bgpls_vpn, bgp_ls_vpn)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l neighbor -d 'Neighbor IP address filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l nlri-type -d 'NLRI type filter (1..=65535; 1=node, 2=link, 3=IPv4 prefix, 4=IPv6 prefix)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from bgp-ls" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -s a -l family -d 'VPN family filter: l3vpn_ipv4_unicast (alias vpnv4) or l3vpn_ipv6_unicast (alias vpnv6)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l neighbor -d 'Source neighbor filter for best routes; peer views take a positional neighbor' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l limit -d 'Maximum rows in the page (default 100 for peer views and filtered queries)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l page-token -d 'Opaque token from the previous page. Continue with the same filters on the live table' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l prefix -d 'Canonical IP prefix; exact unless --longer is set' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l rd -d 'Exact Route Distinguisher (text or 0x plus 16 raw hex digits)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -s l -l longer -d 'Include more specific prefixes matching --prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -f -a "received" -d 'Retained accepted post-policy input from one source neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -f -a "advertised" -d 'Committed local export toward one destination; rows retain source peers'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from vpn" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -s a -l family -d 'Labeled family filter: ipv4_labeled_unicast (alias labeled-v4) or ipv6_labeled_unicast (alias labeled-v6)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l neighbor -d 'Source neighbor filter for best routes; peer views take a positional neighbor' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l limit -d 'Maximum rows in the page (default 100 for peer views and filtered queries)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l page-token -d 'Opaque token from the previous page. Continue with the same filters on the live table' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l prefix -d 'Canonical IP prefix; exact unless --longer is set' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -s l -l longer -d 'Include more specific prefixes matching --prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -f -a "received" -d 'Retained accepted post-policy input from one source neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -f -a "advertised" -d 'Committed local export toward one destination; rows retain source peers'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from labeled" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l neighbor -d 'Filter best routes by source. Use `rtc received PEER` for the peer\'s subscriptions' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l limit -d 'Maximum rows in the page (default 100 for peer views and filtered queries)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l page-token -d 'Opaque token from the previous page. Continue with the same filters on the live table' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l route-target -d 'Exact full RT membership; any form ListRtcRibRoutes prints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l origin-as -d 'Membership origin AS' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -f -a "received" -d 'Retained accepted post-policy input from one source neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -f -a "advertised" -d 'Committed local export toward one destination; rows retain source peers'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from rtc" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l next-hop -d 'Next hop address' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l origin -d 'Origin: igp, egp, incomplete (or 0, 1, 2)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l local-pref -d 'Local preference' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l med -d 'MED' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l as-path -d 'AS path (space-separated)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l communities -d 'Communities (e.g., 65001:100 or BLACKHOLE)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l large-communities -d 'Large communities (e.g., 65001:100:200)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l path-id -d 'Path ID for Add-Path' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l path-id -d 'Path ID for Add-Path' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l owner -d 'Lease owner the injected route belongs to; without it only an unowned route is deleted' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l allow-missing -d 'Succeed and report "not present" when no injected route matches'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l override-owner -d 'Delete the injected route whatever its lease owner, for example a stuck blackhole whose controller is gone'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "lookup" -d 'Find the longest-prefix match in the global best-route table'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "received" -d 'Show received routes from a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "advertised" -d 'Show advertised routes to a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "blackholes" -d 'Show RFC 7999 BLACKHOLE discard install status'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "fib" -d 'Show general unicast FIB route install status'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "bgpls" -d 'Show BGP-LS routes learned from peers (RFC 9552)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "vpn" -d 'Show VPNv4/VPNv6 best routes or a received/advertised view (RFC 4364/4659)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "labeled" -d 'Show labeled-unicast best routes or a received/advertised view (RFC 8277)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "rtc" -d 'Show RT-Constrain routes (RFC 4684, single IPv4 family)'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "add" -d 'Inject a route'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Withdraw a route'
complete -c rbgp -n "__fish_rbgp_using_subcommand rib; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -f -a "nodes" -d 'List topology nodes (BGP-LS node identities across all peers)'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -f -a "links" -d 'List usable directed topology links (with IGP metrics)'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and not __fish_seen_subcommand_from nodes links help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from nodes" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from links" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from help" -f -a "nodes" -d 'List topology nodes (BGP-LS node identities across all peers)'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from help" -f -a "links" -d 'List usable directed topology links (with IGP metrics)'
complete -c rbgp -n "__fish_rbgp_using_subcommand topology; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand orr" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -f -a "advertised" -d 'Compare the live Adj-RIB-Out against an incumbent NDJSON snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -f -a "snapshots" -d 'Compare two complete route snapshots without a daemon'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -f -a "snapshot" -d 'Produce a route snapshot from an incumbent\'s own output (offline; no daemon connection)'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and not __fish_seen_subcommand_from advertised snapshots snapshot help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l neighbor -d 'Neighbor address to compare; may be repeated. Omit to compare every peer present in the snapshot' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l against -d 'Path to the incumbent `rbgp-ribsnap/2` NDJSON snapshot' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -s a -l family -d 'Address family filter (ipv4_unicast, ipv6_unicast); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l max-routes -d 'Maximum retained routes per side; exceeding it refuses the comparison (exit 2)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l max-input-bytes -d 'Maximum snapshot bytes read; exceeding it refuses the comparison (exit 2)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l ignore-attribute -d 'Attribute to exclude from comparison on both sides (origin, as_path, next_hop, med, local_pref, communities, extended_communities, large_communities, unknown); may be repeated' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l detail -d 'Maximum detailed difference rows in human output (--json is always complete)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l deadline -d 'Aggregate wall-clock budget for the live query phase, starting after bounded local snapshot parsing and shared by ListNeighbors, GetGlobal and every ListAdvertisedRoutes page; expiry refuses the comparison (exit 2)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from advertised" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l family -d 'Require both captures to cover this family, even for empty tables' -r -f -a "vpnv4\t''
vpnv6\t''
evpn\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l max-routes -d 'Maximum retained routes per input; exceeding it exits 2' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l max-input-bytes -d 'Maximum bytes per input; exceeding it exits 2' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l detail -d 'Maximum detailed difference rows in human output (--json is complete)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshots" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -f -a "from-bgp" -d 'Convert one BGP session to a VPN or EVPN snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -f -a "from-mrt" -d 'Convert an RFC 6396 TABLE_DUMP_V2 MRT dump into a snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -f -a "from-bmp" -d 'Convert a captured RFC 7854/8671 BMP byte stream into a snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from snapshot" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from help" -f -a "advertised" -d 'Compare the live Adj-RIB-Out against an incumbent NDJSON snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from help" -f -a "snapshots" -d 'Compare two complete route snapshots without a daemon'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from help" -f -a "snapshot" -d 'Produce a route snapshot from an incumbent\'s own output (offline; no daemon connection)'
complete -c rbgp -n "__fish_rbgp_using_subcommand diff; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -s a -l family -d 'Address family (ipv4_flowspec, ipv6_flowspec, l3vpn_ipv4_flowspec, l3vpn_ipv6_flowspec)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''
2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -f -a "advertised" -d 'Show committed post-export-policy rules toward a destination peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -f -a "received" -d 'Show retained received candidates, including infeasible and nonselected rules'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -f -a "add" -d 'Add a FlowSpec rule'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -f -a "delete" -d 'Delete a FlowSpec rule'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and not __fish_seen_subcommand_from advertised received add delete help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -s a -l family -d 'Global or VPN FlowSpec family; defaults to both global families' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''
2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from advertised" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -s a -l family -d 'Global or VPN FlowSpec family; defaults to both global families' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''
2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from received" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -s a -l family -d 'Address family (ipv4_flowspec, ipv6_flowspec, l3vpn_ipv4_flowspec, l3vpn_ipv6_flowspec)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l rd -d 'Route distinguisher (required for VPN families), e.g. 65000:100' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l route-target -d 'VPN scope route target; repeat for multiple targets' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l match -d 'Match components; repeat the flag or separate them with spaces' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l action -d 'Actions (e.g., drop, rate=1000, redirect=65001:100)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''
2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -s a -l family -d 'Address family (ipv4_flowspec, ipv6_flowspec, l3vpn_ipv4_flowspec, l3vpn_ipv6_flowspec)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l rd -d 'Route distinguisher identifying the VPN rule' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l match -d 'Match components identifying the rule' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l owner -d 'Lease owner the injected rule belongs to; without it only an unowned rule is deleted' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''
2\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l allow-missing -d 'Succeed and report "not present" when no injected rule matches'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l override-owner -d 'Delete the injected rule whatever its lease owner, for example a stuck filter whose controller is gone'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from help" -f -a "advertised" -d 'Show committed post-export-policy rules toward a destination peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from help" -f -a "received" -d 'Show retained received candidates, including infeasible and nonselected rules'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from help" -f -a "add" -d 'Add a FlowSpec rule'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete a FlowSpec rule'
complete -c rbgp -n "__fish_rbgp_using_subcommand flowspec; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l route-type -d 'Route type filter (1..=6) — applies when no subcommand is given' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l neighbor -d 'Neighbor IP address filter (list mode only)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l rd -d 'Route Distinguisher filter (list mode only), e.g. "65000:100"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "best" -d 'Bounded, filtered page of installed EVPN best routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "received" -d 'Accepted post-policy EVPN routes from a peer; absence does not prove it sent none'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "advertised" -d 'Committed EVPN routes advertised to a peer (rows retain their source peer)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "explain" -d 'Explain one exact EVPN key, its selection, and optional export destination'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "add-mac-ip" -d 'Inject a Type 2 MAC/IP route'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "add-imet" -d 'Inject a Type 3 IMET route'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "add-ip-prefix" -d 'Inject a Type 5 IP Prefix route'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "delete-mac-ip" -d 'Withdraw a Type 2 MAC/IP route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "delete-imet" -d 'Withdraw a Type 3 IMET route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "delete-ip-prefix" -d 'Withdraw a Type 5 IP Prefix route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "clear-duplicate-mac" -d 'Clear one duplicate-MAC local-origin quarantine'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "duplicate-mac-quarantines" -d 'List active duplicate-MAC local-origin quarantines'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "es" -d 'Ethernet Segment runtime controls and diagnose state'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "runtime" -d 'Show the committed EVPN runtime generation'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "instances" -d 'List local EVPN instances configured on this VTEP'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "nexthops" -d 'List rustbgpd-owned FDB nexthop groups (aliasing ECMP)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "managed-netdevs" -d 'List managed EVPN netdev ownership/status rows'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "vrfs" -d 'List configured IP-VRFs and their readiness verdict'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "diagnose" -d 'Summarize EVPN VTEP alpha state and key metrics'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and not __fish_seen_subcommand_from best received advertised explain add-mac-ip add-imet add-ip-prefix delete-mac-ip delete-imet delete-ip-prefix clear-duplicate-mac duplicate-mac-quarantines es runtime instances nexthops managed-netdevs vrfs diagnose help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l route-type -d 'Only this EVPN route type (1..=6)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l neighbor -d 'Source neighbor filter for the installed best route' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l rd -d 'Exact Route Distinguisher (text or 0x plus 16 raw hex digits)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l mac -d 'Exact Type 2 MAC address' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l esi -d 'Exact 10-byte Ethernet Segment Identifier' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l vni -d 'VXLAN VNI in either label; MPLS routes do not match' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l limit -d 'Maximum rows in the page (default 100 for peer views and filtered queries)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l page-token -d 'Opaque token from the previous page. Continue with the same filters on the live table' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from best" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l route-type -d 'Only this route type (1..=6)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l rd -d 'Exact Route Distinguisher (text or 0x plus 16 raw hex digits)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l mac -d 'Exact Type 2 MAC address' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l esi -d 'Exact 10-byte Ethernet Segment Identifier' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l vni -d 'VXLAN VNI in either label; MPLS routes do not match' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l limit -d 'Maximum rows in this page (1..=1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l page-token -d 'Opaque token from the previous live page. Keep the same peer and filters' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from received" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l route-type -d 'Only this route type (1..=6)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l rd -d 'Exact Route Distinguisher (text or 0x plus 16 raw hex digits)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l mac -d 'Exact Type 2 MAC address' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l esi -d 'Exact 10-byte Ethernet Segment Identifier' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l vni -d 'VXLAN VNI in either label; MPLS routes do not match' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l limit -d 'Maximum rows in this page (1..=1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l page-token -d 'Opaque token from the previous live page. Keep the same peer and filters' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from advertised" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -f -a "smet" -d 'Type 6: exact selective multicast key (flags are not identity)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -f -a "mac-ip" -d 'Type 2: omitted IP selects the MAC-only key, not all host IPs'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -f -a "imet" -d 'Type 3: exact inclusive multicast originator'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -f -a "es" -d 'Type 4: exact Ethernet Segment and originator'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -f -a "ip-prefix" -d 'Type 5: exact canonical prefix; nonzero Ethernet Tags are supported'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -f -a "ead-per-es" -d 'Type 1 per-ES: the Ethernet Tag is always MAX_ET'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -f -a "ead-per-evi" -d 'Type 1 per-EVI: MAX_ET is not a per-EVI key'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from explain" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l rd -d 'Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l ethernet-tag -d 'Ethernet-tag identifying the EVI (default 0)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l mac -d 'MAC address "aa:bb:cc:dd:ee:ff"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l ip -d 'Host IP (optional — MAC-only route if omitted)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l label -d 'VNI for this EVI (required)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l label2 -d 'Optional second label for RFC 9135 symmetric IRB' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l next-hop -d 'VTEP loopback IP (next-hop)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l rt -d 'Optional route targets, each "asn:value"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l no-vxlan-encap -d 'Disable the RFC 8365 VXLAN encapsulation ext community'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-mac-ip" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l rd -d 'Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l ethernet-tag -d 'Ethernet-tag identifying the EVI (default 0)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l ip -l originator-ip -d 'Originator IP (required for Type 3)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l next-hop -d 'VTEP loopback IP (next-hop)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l rt -d 'Optional route targets, each "asn:value"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l no-vxlan-encap -d 'Disable the RFC 8365 VXLAN encapsulation ext community'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-imet" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l rd -d 'Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l ethernet-tag -d 'Ethernet Tag ID. Must be 0 for supported Type 5 injection' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l prefix -d 'IP prefix, e.g. "10.0.0.0/24" or "2001:db8::/48"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l label -d 'L3VNI for this IP-VRF' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l next-hop -d 'VTEP loopback IP (next-hop)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l gateway -d 'Optional Type 5 Gateway IP for overlay-index injection. Omit for interface-less Type 5' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l router-mac -d 'Router MAC extended community value. Required unless --no-vxlan-encap is set' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l rt -d 'Optional route targets, each "asn:value"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l no-vxlan-encap -d 'Disable the RFC 8365 VXLAN encapsulation ext community'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from add-ip-prefix" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l rd -d 'Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l ethernet-tag -d 'Ethernet-tag identifying the EVI (default 0)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l mac -d 'MAC address "aa:bb:cc:dd:ee:ff"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l ip -d 'Host IP (omit for the MAC-only route)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-mac-ip" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l rd -d 'Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l ethernet-tag -d 'Ethernet-tag identifying the EVI (default 0)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l ip -l originator-ip -d 'Originator IP' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-imet" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l rd -d 'Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l ethernet-tag -d 'Ethernet Tag ID. Must be 0 for Type 5 withdrawal' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l prefix -d 'IP prefix, e.g. "10.0.0.0/24" or "2001:db8::/48"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from delete-ip-prefix" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l vni -d 'L2VNI containing the quarantined MAC' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l mac -d 'MAC address "aa:bb:cc:dd:ee:ff"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from clear-duplicate-mac" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from duplicate-mac-quarantines" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -f -a "list" -d 'List configured Ethernet Segments'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -f -a "drain" -d 'Drain an Ethernet Segment before access-circuit maintenance'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -f -a "undrain" -d 'Undrain an Ethernet Segment'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from es" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from runtime" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from instances" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from nexthops" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from managed-netdevs" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from vrfs" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from diagnose" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "best" -d 'Bounded, filtered page of installed EVPN best routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "received" -d 'Accepted post-policy EVPN routes from a peer; absence does not prove it sent none'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "advertised" -d 'Committed EVPN routes advertised to a peer (rows retain their source peer)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "explain" -d 'Explain one exact EVPN key, its selection, and optional export destination'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "add-mac-ip" -d 'Inject a Type 2 MAC/IP route'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "add-imet" -d 'Inject a Type 3 IMET route'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "add-ip-prefix" -d 'Inject a Type 5 IP Prefix route'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "delete-mac-ip" -d 'Withdraw a Type 2 MAC/IP route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "delete-imet" -d 'Withdraw a Type 3 IMET route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "delete-ip-prefix" -d 'Withdraw a Type 5 IP Prefix route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "clear-duplicate-mac" -d 'Clear one duplicate-MAC local-origin quarantine'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "duplicate-mac-quarantines" -d 'List active duplicate-MAC local-origin quarantines'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "es" -d 'Ethernet Segment runtime controls and diagnose state'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "runtime" -d 'Show the committed EVPN runtime generation'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "instances" -d 'List local EVPN instances configured on this VTEP'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "nexthops" -d 'List rustbgpd-owned FDB nexthop groups (aliasing ECMP)'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "managed-netdevs" -d 'List managed EVPN netdev ownership/status rows'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "vrfs" -d 'List configured IP-VRFs and their readiness verdict'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "diagnose" -d 'Summarize EVPN VTEP alpha state and key metrics'
complete -c rbgp -n "__fish_rbgp_using_subcommand evpn; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -s a -l family -d 'Address family filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand watch" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l neighbor -d 'Neighbor address filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -s a -l family -d 'Address family filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l prefix -d 'Exact prefix filter, e.g. 203.0.113.0/24' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l limit -d 'Maximum recent route events to return (default 100; route history only)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l all -d 'Return the daemon\'s full retained route-event window (route history only)'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -f -a "watch" -d 'Watch the unified live event stream'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -f -a "sessions" -d 'Show recent session lifecycle events'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -f -a "policy" -d 'Show recent policy / neighbor-set / peer-group / chain mutation events'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -f -a "evpn" -d 'Show recent EVPN route events'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and not __fish_seen_subcommand_from watch sessions policy evpn help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l category -d 'Event category filter: route, session, policy, dataplane, evpn, bfd' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l neighbor -d 'Neighbor address filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -s a -l family -d 'Address family filter (ipv4_unicast or ipv6_unicast)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l prefix -d 'Exact prefix filter, e.g. 203.0.113.0/24' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l type -d 'Event type filter (comma-separated)' -r -f -a "added\t''
withdrawn\t''
best_changed\t''
policy_filtered\t''
state_changed\t''
established\t''
lost\t''
peer_added\t''
peer_removed\t''
peer_enabled\t''
peer_disabled\t''
max_prefix_warning\t''
notification_sent\t''
notification_received\t''
policy_changed\t''
dataplane_status_changed\t''
dataplane_route_installed\t''
dataplane_route_withdrawn\t''
dataplane_route_failed\t''
evpn_added\t''
evpn_withdrawn\t''
evpn_best_changed\t''
bfd_up\t''
bfd_down\t''
bfd_state_changed\t''
stream_lagged\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l backfill -d 'Print recent route history before tailing the live stream. Applies only to route-capable event streams. Replays the daemon\'s process-local route ring, which resets on restart' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from watch" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l neighbor -d 'Neighbor address filter' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l type -d 'Session event type filter (comma-separated)' -r -f -a "state_changed\t''
established\t''
lost\t''
peer_added\t''
peer_removed\t''
peer_enabled\t''
peer_disabled\t''
max_prefix_warning\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l limit -d 'Maximum recent session events to return (default 100)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l all -d 'Return the daemon\'s full retained session event window'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from sessions" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l neighbor -d 'Neighbor address filter. Only peer-scoped policy events match' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l type -d 'Policy event type filter (comma-separated)' -r -f -a "policy_changed\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l limit -d 'Maximum recent policy events to return (default 100)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l all -d 'Return the daemon\'s full retained policy event window'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from policy" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l neighbor -d 'Neighbor address filter. Matches current and previous best-path peer' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l route-type -d 'EVPN route type filter (1..=6)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l rd -d 'Route Distinguisher filter, e.g. "65000:100"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l type -d 'EVPN event type filter (comma-separated)' -r -f -a "evpn_added\t''
evpn_withdrawn\t''
evpn_best_changed\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l limit -d 'Maximum recent EVPN events to return (default 100)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l all -d 'Return the daemon\'s full retained EVPN event window'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from evpn" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from help" -f -a "watch" -d 'Watch the unified live event stream'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from help" -f -a "sessions" -d 'Show recent session lifecycle events'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from help" -f -a "policy" -d 'Show recent policy / neighbor-set / peer-group / chain mutation events'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from help" -f -a "evpn" -d 'Show recent EVPN route events'
complete -c rbgp -n "__fish_rbgp_using_subcommand events; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -l liveness -d 'Check only authenticated gRPC responsiveness, without actor readiness or topology'
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand health" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l output -d 'Output tarball path. Defaults to `rustbgpd-doctor-<unix-seconds>.tar.gz` in the first writable of: the working directory, the daemon\'s runtime state dir, the temp dir' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l log-file -d 'Daemon log file to tail (last 1000 lines) into the bundle. Without it the manifest records that the daemon logs to stdout/journald' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l pre-upgrade -d 'Add the pre-upgrade checks against CONFIG, the file the upgraded daemon will boot. A pending or ambiguous confirmed transaction, an active runtime-config settlement owner, unavailable or denied evidence, and a candidate/live RFC 8212 posture mismatch are red with the operator action to take. Read-only: nothing is confirmed, aborted, rewritten, or stopped. Samples are taken separately, not atomically. Follow a green result with the coordinated stop' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand doctor" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand metrics" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -l reason -d 'Shutdown reason' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -s y -l yes -d 'Skip the confirmation prompt (asked only on a terminal)'
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand shutdown" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -l cancel -d 'End the preparation; the next stop is an ordinary one'
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand prepare-restart" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand mrt-dump" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l neighbor -d 'Neighbor address; this or --all is required' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l all -d 'Toggle every currently-managed peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l clear -d 'Clear instead of enabling'
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -s y -l yes -d 'Skip the confirmation prompt for an all-peers change (asked only on a terminal)'
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand gshut" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -s i -l interval -d 'Poll interval in seconds (1-60)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand top" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "list" -d 'List configured TOML policy definitions (names + statement counts)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "check" -d 'Check an `.rpol` policy file locally (parse, typecheck, tests)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "fmt" -d 'Format `.rpol` files in the one canonical style'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "test" -d 'Dry-run a candidate `.rpol` policy against the live RIB'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "compare" -d 'Compare a candidate chain with the one installed for a peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "get" -d 'Show one TOML policy definition by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "set" -d 'Set (create or replace) a policy from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "delete" -d 'Delete a policy by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "chain" -d 'Manage global / per-neighbor import/export chains'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "stats" -d 'Show live per-term policy hit counters'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "counters" -d 'Show live per-term policy hit counters'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "explain" -d 'Explain the policy decision for a prefix on a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "conditional-advertisements" -d 'Show conditional-advertisement state'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "conditional" -d 'Show conditional-advertisement state'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and not __fish_seen_subcommand_from list check fmt test compare get set delete chain stats counters explain conditional-advertisements conditional help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l root -d 'Additional policy root for `import` resolution (repeatable; the main file\'s directory is always a root) — mirror of the daemon\'s `[policy] rpol_roots`' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l max-graph-bytes -d 'Total source-byte budget for the resolved import graph — mirror of the daemon\'s `[policy] rpol_max_graph_bytes` (default 256 MiB). Set this to match a daemon whose budget was raised, so the offline verdict matches the daemon\'s' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l coverage-min -d 'Minimum acceptable exercised-term percentage, from 0 through 100 (implies --coverage): exit 3 when coverage falls below PCT (CI gate). Diagnostics (1) and test failures (2) take precedence' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l coverage-matched-min -d 'Minimum acceptable matched-term percentage, from 0 through 100 (implies --coverage): exit 3 when fewer source terms match a test route. Independent of --coverage-min; diagnostics (1) and test failures (2) take precedence. Does not guarantee branch coverage or detect every widened guard' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l deny-lints -d 'Fail the check (exit 4) on the named lints, comma-separated: unused-set, unused-dataset, unused-fn, unreachable-term, unreachable-branch, unreferenced-policy, optional-field-negation. Bare `--deny-lints` denies every lint. Lints are always computed; without this flag they are warnings and never change the exit code. Exit codes 1, 2 and 3 take precedence' -f -a "unused-set\t''
unused-dataset\t''
unused-fn\t''
unreachable-term\t''
unreachable-branch\t''
unreferenced-policy\t''
optional-field-negation\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l list-deps -d 'Print the resolved import graph — each module\'s path, SHA-256 content hash, and imports — instead of running tests (audit/packaging aid)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l coverage -d 'Report which policy terms the in-language tests exercised (evaluated vs. matched, per term) plus the static lints that --deny-lints names. A report only — it never changes the exit code by itself'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l fail-on-empty -d 'Exit 2 when the file and its imports define no `test` block, so an empty suite cannot pass a CI gate'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from check" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -l check -d 'Rewrite nothing; print a diff and exit 1 when any file is not canonically formatted (CI mode)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from fmt" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l policy -d 'Policy to evaluate: a name, or a call-form for parameterized policies, e.g. "customer-in(200, cust-65001)"' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l direction -d 'Evaluation direction: import (retained post-policy Adj-RIB-In: routes admitted when received or last re-evaluated; newly admitted routes are not visible) or export (Loc-RIB best routes)' -r -f -a "import\t''
export\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l neighbor -d 'Neighbor address: restricts the import snapshot to one peer\'s retained post-policy Adj-RIB-In, or sets the export evaluation target' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -s a -l family -d 'Address family filter (ipv4_unicast, ipv6_unicast)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l limit -d 'Maximum routes to evaluate (default: every route in the snapshot)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l show-changes -d 'Maximum before/after attribute diffs to show (up to 1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l dataset -d 'Candidate dataset binding NAME=PATH (repeat for each declared dataset)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l show-rejected -d 'Maximum currently carried routes rejected by the candidate to show (up to 1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l all -d 'Evaluate every route in the snapshot (the default)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from test" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l policy -d 'Candidate policy, a name or call form such as "customer-in(200)"; repeat in chain order to compare a whole candidate chain' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l replace -d 'Installed chain member that the single --policy replaces; every other installed member stays in place' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l neighbor -d 'Neighbor whose installed chain is the baseline' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l direction -d 'Which of the neighbor\'s chains to compare' -r -f -a "import\t''
export\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -s a -l family -d 'Address family filter (ipv4_unicast, ipv6_unicast)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l limit -d 'Maximum routes to evaluate (default: every route in the snapshot)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l max-samples -d 'Maximum sample routes to show per class (up to 1000)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l dataset -d 'Candidate dataset binding NAME=PATH (repeat for each declared dataset)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l all -d 'Evaluate every route in the snapshot (the default)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from compare" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from get" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -l from-file -d 'JSON file containing the policy definition' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from set" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -f -a "show" -d 'Show the global or per-neighbor chain assignments'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -f -a "set-import" -d 'Replace the import chain'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -f -a "set-export" -d 'Replace the export chain'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -f -a "clear-import" -d 'Clear the import chain entirely'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -f -a "clear-export" -d 'Clear the export chain entirely'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from chain" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l neighbor -d 'Restrict to one neighbor\'s installed chain' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l direction -d 'Direction: import, export, or both' -r -f -a "import\t''
export\t''
both\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l allow-partial -d 'Return usable fleet import rows when selected sessions exit'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from stats" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l neighbor -d 'Restrict to one neighbor\'s installed chain' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l direction -d 'Direction: import, export, or both' -r -f -a "import\t''
export\t''
both\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l allow-partial -d 'Return usable fleet import rows when selected sessions exit'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from counters" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l neighbor -d 'Neighbor (peer) address whose decision to explain' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l prefix -d 'Prefix in CIDR form, e.g. `192.0.2.0/24` or `2001:db8::/32`' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l path-id -d 'Add-Path identifier (import only); omit to show every matching path' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l direction -d 'Direction: import or export' -r -f -a "import\t''
export\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from explain" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional-advertisements" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from conditional" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "list" -d 'List configured TOML policy definitions (names + statement counts)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "check" -d 'Check an `.rpol` policy file locally (parse, typecheck, tests)'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "fmt" -d 'Format `.rpol` files in the one canonical style'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "test" -d 'Dry-run a candidate `.rpol` policy against the live RIB'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "compare" -d 'Compare a candidate chain with the one installed for a peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "get" -d 'Show one TOML policy definition by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "set" -d 'Set (create or replace) a policy from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete a policy by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "chain" -d 'Manage global / per-neighbor import/export chains'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "stats" -d 'Show live per-term policy hit counters'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "explain" -d 'Explain the policy decision for a prefix on a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "conditional-advertisements" -d 'Show conditional-advertisement state'
complete -c rbgp -n "__fish_rbgp_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -f -a "list" -d 'List configured neighbor sets'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -f -a "get" -d 'Show one neighbor set by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -f -a "set" -d 'Set (create or replace) a neighbor set from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -f -a "delete" -d 'Delete a neighbor set'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and not __fish_seen_subcommand_from list get set delete help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from get" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -l from-file -d 'JSON file containing the neighbor-set definition' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from set" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from help" -f -a "list" -d 'List configured neighbor sets'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from help" -f -a "get" -d 'Show one neighbor set by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from help" -f -a "set" -d 'Set (create or replace) a neighbor set from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete a neighbor set'
complete -c rbgp -n "__fish_rbgp_using_subcommand neighbor-set; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -f -a "list" -d 'List configured peer groups'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -f -a "get" -d 'Show one peer group by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -f -a "set" -d 'Set (create or replace) a peer group from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -f -a "delete" -d 'Delete a peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -f -a "attach" -d 'Bind a neighbor to a peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -f -a "detach" -d 'Unbind a neighbor from its peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and not __fish_seen_subcommand_from list get set delete attach detach help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from get" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -l from-file -d 'JSON file containing the peer-group definition' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from set" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -l group -d 'Peer-group name' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from attach" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from detach" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from help" -f -a "list" -d 'List configured peer groups'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from help" -f -a "get" -d 'Show one peer group by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from help" -f -a "set" -d 'Set (create or replace) a peer group from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete a peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from help" -f -a "attach" -d 'Bind a neighbor to a peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from help" -f -a "detach" -d 'Unbind a neighbor from its peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand peer-group; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -f -a "list" -d 'List configured dynamic neighbor ranges'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -f -a "add" -d 'Add a dynamic neighbor range'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -f -a "delete" -d 'Delete a dynamic neighbor range by prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and not __fish_seen_subcommand_from list add delete help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l peer-group -d 'Peer group the dynamic peers inherit' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l remote-asn -d 'Expected remote ASN (0 = wildcard; eBGP-only groups exclude the local ASN)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l description -d 'Optional description' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from help" -f -a "list" -d 'List configured dynamic neighbor ranges'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from help" -f -a "add" -d 'Add a dynamic neighbor range'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete a dynamic neighbor range by prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand dynamic-neighbor; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -f -a "list" -d 'List the configured FIB tables and runtime availability'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -f -a "set" -d 'Create or replace a FIB table by name (full definition, not a patch)'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -f -a "delete" -d 'Delete a FIB table by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and not __fish_seen_subcommand_from list set delete help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l table-id -d 'Linux route table id' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l metric -d 'Kernel route metric / priority for daemon-owned rows' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l families -d 'Address families (comma-separated, e.g. ipv4_unicast,ipv6_unicast). Empty defaults to both unicast families' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l allowed-peer-group -d 'Peer-group allow-list (repeatable / comma-separated). Empty = all' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l allowed-neighbor -d 'Neighbor-address allow-list (repeatable / comma-separated). Empty = all' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l max-routes -d 'Hard cap on eligible routes (rows). Unset = no cap' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l maximum-paths -d 'Global ECMP cap (1..=256). Unset/1 = single next-hop' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l maximum-paths-ebgp -d 'Per-class eBGP ECMP cap (overrides maximum_paths for eBGP)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l maximum-paths-ibgp -d 'Per-class iBGP ECMP cap (overrides maximum_paths for iBGP)' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from set" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -l json-version -d 'Wrap supported JSON documents in a versioned envelope (requires --json; works on global, neighbor/summary, bfd, rpki, rib, topology, orr, flowspec, evpn, health, reload, shutdown, gshut, neighbor-set, peer-group, dynamic-neighbor, fib-table, config (except diff/import), and policy (except check/fmt); major 2 for neighbor, summary, and flowspec; 1 elsewhere)' -r -f -a "1\t''"
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from help" -f -a "list" -d 'List the configured FIB tables and runtime availability'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from help" -f -a "set" -d 'Create or replace a FIB table by name (full definition, not a patch)'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from help" -f -a "delete" -d 'Delete a FIB table by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand fib-table; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand completions" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -s s -l addr -d 'gRPC server address or unix:///path/to/socket' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -l token-file -d 'Bearer token file for authenticated gRPC endpoints' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -l tls-ca -d 'PEM CA bundle used to verify an HTTPS server (required for HTTPS)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -l tls-cert -d 'PEM client certificate chain for mTLS (requires --tls-key)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -l tls-key -d 'PEM client private key for mTLS (requires --tls-cert)' -r -F
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -l tls-server-name -d 'Server certificate name to verify instead of the HTTPS address host' -r
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -s j -l json -d 'Output in JSON format'
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -l no-color -d 'Disable colored output'
complete -c rbgp -n "__fish_rbgp_using_subcommand man" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "global" -d 'Show daemon global configuration'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "config" -d 'Plan, apply, confirm, roll back, and inspect runtime configuration'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "reload" -d 'Reload the config file (SIGHUP) and wait for the reload\'s outcome'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "neighbor" -d 'Manage BGP neighbors'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "bfd" -d 'Inspect single-hop and multihop BFD sessions'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "rpki" -d 'Inspect RPKI caches and validate origins or AS paths'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "rib" -d 'Query and manage the RIB'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "topology" -d 'Show the RFC 9107 ORR topology graph derived from BGP-LS'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "orr" -d 'Show RFC 9107 ORR per-vantage status (resolution, SPF reach, peers)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "diff" -d 'Compare live RIB views against an external snapshot (read-only)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "flowspec" -d 'Manage FlowSpec routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "evpn" -d 'List, explain, inject, and withdraw EVPN routes; inspect VTEP state'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "watch" -d 'Watch route updates (streaming)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "events" -d 'Show recent route update events'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "health" -d 'Check daemon health'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "doctor" -d 'Run red/green triage checks and write a redacted support bundle'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "metrics" -d 'Show Prometheus metrics'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "shutdown" -d 'Request daemon shutdown'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "prepare-restart" -d 'Prepare the daemon for a planned restart'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "mrt-dump" -d 'Trigger an on-demand MRT dump'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "gshut" -d 'Toggle the RFC 8326 GRACEFUL_SHUTDOWN community on outbound updates'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "top" -d 'Live TUI dashboard'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "policy" -d 'Manage policy definitions and import/export chains'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "neighbor-set" -d 'Manage named neighbor sets used by policy'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "peer-group" -d 'Manage peer groups and neighbor membership'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "dynamic-neighbor" -d 'Manage dynamic-neighbor prefix ranges'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "fib-table" -d 'Manage general unicast FIB export tables at runtime'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "completions" -d 'Generate shell completions'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "man" -d 'Print the rbgp man page (roff) to stdout'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and not __fish_seen_subcommand_from global config reload neighbor bfd rpki rib topology orr diff flowspec evpn watch events health doctor metrics shutdown prepare-restart mrt-dump gshut top policy neighbor-set peer-group dynamic-neighbor fib-table completions man help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "diff" -d 'Diff a candidate TOML file or preview a retained rollback against the daemon\'s live runtime snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "plan" -d 'Validate and classify a candidate transaction without mutation'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "apply" -d 'Commit a previously planned candidate transaction'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "confirm" -d 'Confirm a pending confirmed config transaction'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "abort" -d 'Abort a pending confirmed config transaction and roll back immediately'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "status" -d 'Show pending or last confirmed-transaction lifecycle state'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "last-reload" -d 'Show the latest process-local SIGHUP outcome and bounded effect receipt'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "history" -d 'List retained config-history rows (newest first)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "rollback" -d 'Roll back to an eligible config snapshot (Junos `rollback N`)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "effective" -d 'Dump the daemon\'s effective running config (defaults resolved)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from config" -f -a "import" -d 'Import a BIRD 2/3 / FRR / GoBGP config into a rustbgpd config.toml'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "add" -d 'Add a new neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "delete" -d 'Delete this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "enable" -d 'Enable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "disable" -d 'Disable this neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "reset" -d 'Reset this neighbor\'s session (static peers retry; dynamic peers reconnect inbound)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "refresh-in" -d 'Re-apply import policy by requesting an inbound route refresh'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "refresh-out" -d 'Re-send this peer\'s current exportable outbound routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "replay-out" -d 'Replay this peer\'s negotiated IPv4/IPv6 unicast routes with terminal UPDATE EoRs'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor" -f -a "prefix-limits" -d 'Compare inbound prefix limits with current counts and suggest values'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from bfd" -f -a "show" -d 'Show a single BFD session by peer address'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rpki" -f -a "aspa" -d 'Look up one customer\'s merged ASPA provider set'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rpki" -f -a "verify-path" -d 'Verify a literal effective AS_PATH for hypothetical eBGP unicast ingress'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rpki" -f -a "caches" -d 'List configured RTR caches and accepted validation epochs'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rpki" -f -a "validate" -d 'Validate one CIDR prefix and origin ASN'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "lookup" -d 'Find the longest-prefix match in the global best-route table'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "received" -d 'Show received routes from a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "advertised" -d 'Show advertised routes to a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "blackholes" -d 'Show RFC 7999 BLACKHOLE discard install status'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "fib" -d 'Show general unicast FIB route install status'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "bgpls" -d 'Show BGP-LS routes learned from peers (RFC 9552)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "vpn" -d 'Show VPNv4/VPNv6 best routes or a received/advertised view (RFC 4364/4659)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "labeled" -d 'Show labeled-unicast best routes or a received/advertised view (RFC 8277)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "rtc" -d 'Show RT-Constrain routes (RFC 4684, single IPv4 family)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "add" -d 'Inject a route'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from rib" -f -a "delete" -d 'Withdraw a route'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from topology" -f -a "nodes" -d 'List topology nodes (BGP-LS node identities across all peers)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from topology" -f -a "links" -d 'List usable directed topology links (with IGP metrics)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from diff" -f -a "advertised" -d 'Compare the live Adj-RIB-Out against an incumbent NDJSON snapshot'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from diff" -f -a "snapshots" -d 'Compare two complete route snapshots without a daemon'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from diff" -f -a "snapshot" -d 'Produce a route snapshot from an incumbent\'s own output (offline; no daemon connection)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from flowspec" -f -a "advertised" -d 'Show committed post-export-policy rules toward a destination peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from flowspec" -f -a "received" -d 'Show retained received candidates, including infeasible and nonselected rules'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from flowspec" -f -a "add" -d 'Add a FlowSpec rule'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from flowspec" -f -a "delete" -d 'Delete a FlowSpec rule'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "best" -d 'Bounded, filtered page of installed EVPN best routes'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "received" -d 'Accepted post-policy EVPN routes from a peer; absence does not prove it sent none'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "advertised" -d 'Committed EVPN routes advertised to a peer (rows retain their source peer)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "explain" -d 'Explain one exact EVPN key, its selection, and optional export destination'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "add-mac-ip" -d 'Inject a Type 2 MAC/IP route'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "add-imet" -d 'Inject a Type 3 IMET route'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "add-ip-prefix" -d 'Inject a Type 5 IP Prefix route'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "delete-mac-ip" -d 'Withdraw a Type 2 MAC/IP route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "delete-imet" -d 'Withdraw a Type 3 IMET route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "delete-ip-prefix" -d 'Withdraw a Type 5 IP Prefix route by its key fields'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "clear-duplicate-mac" -d 'Clear one duplicate-MAC local-origin quarantine'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "duplicate-mac-quarantines" -d 'List active duplicate-MAC local-origin quarantines'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "es" -d 'Ethernet Segment runtime controls and diagnose state'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "runtime" -d 'Show the committed EVPN runtime generation'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "instances" -d 'List local EVPN instances configured on this VTEP'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "nexthops" -d 'List rustbgpd-owned FDB nexthop groups (aliasing ECMP)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "managed-netdevs" -d 'List managed EVPN netdev ownership/status rows'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "vrfs" -d 'List configured IP-VRFs and their readiness verdict'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from evpn" -f -a "diagnose" -d 'Summarize EVPN VTEP alpha state and key metrics'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from events" -f -a "watch" -d 'Watch the unified live event stream'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from events" -f -a "sessions" -d 'Show recent session lifecycle events'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from events" -f -a "policy" -d 'Show recent policy / neighbor-set / peer-group / chain mutation events'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from events" -f -a "evpn" -d 'Show recent EVPN route events'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "list" -d 'List configured TOML policy definitions (names + statement counts)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "check" -d 'Check an `.rpol` policy file locally (parse, typecheck, tests)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "fmt" -d 'Format `.rpol` files in the one canonical style'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "test" -d 'Dry-run a candidate `.rpol` policy against the live RIB'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "compare" -d 'Compare a candidate chain with the one installed for a peer'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "get" -d 'Show one TOML policy definition by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "set" -d 'Set (create or replace) a policy from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "delete" -d 'Delete a policy by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "chain" -d 'Manage global / per-neighbor import/export chains'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "stats" -d 'Show live per-term policy hit counters'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "explain" -d 'Explain the policy decision for a prefix on a neighbor'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "conditional-advertisements" -d 'Show conditional-advertisement state'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor-set" -f -a "list" -d 'List configured neighbor sets'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor-set" -f -a "get" -d 'Show one neighbor set by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor-set" -f -a "set" -d 'Set (create or replace) a neighbor set from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from neighbor-set" -f -a "delete" -d 'Delete a neighbor set'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from peer-group" -f -a "list" -d 'List configured peer groups'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from peer-group" -f -a "get" -d 'Show one peer group by name'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from peer-group" -f -a "set" -d 'Set (create or replace) a peer group from a JSON file'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from peer-group" -f -a "delete" -d 'Delete a peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from peer-group" -f -a "attach" -d 'Bind a neighbor to a peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from peer-group" -f -a "detach" -d 'Unbind a neighbor from its peer group'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from dynamic-neighbor" -f -a "list" -d 'List configured dynamic neighbor ranges'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from dynamic-neighbor" -f -a "add" -d 'Add a dynamic neighbor range'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from dynamic-neighbor" -f -a "delete" -d 'Delete a dynamic neighbor range by prefix'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from fib-table" -f -a "list" -d 'List the configured FIB tables and runtime availability'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from fib-table" -f -a "set" -d 'Create or replace a FIB table by name (full definition, not a patch)'
complete -c rbgp -n "__fish_rbgp_using_subcommand help; and __fish_seen_subcommand_from fib-table" -f -a "delete" -d 'Delete a FIB table by name'
