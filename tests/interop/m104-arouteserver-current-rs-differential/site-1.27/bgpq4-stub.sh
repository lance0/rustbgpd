#!/bin/sh
# M104 1.27.0 leg — canned bgpq4 replacement honoring `-R <max_len>`.
#
# When `filtering.irrdb.allow_longer_prefixes: True` is set, ARouteServer
# passes `-R 32` (IPv4) or `-R 128` (IPv6) to bgpq4 so IRRdb prefix sets
# cover more-specifics such as /32 blackhole announcements while ordinary
# non-blackhole routes remain bounded by `filtering.ipv4_pref_len`.

label=""
ip_ver=4
max_len=""
object=""
prev=""
for arg in "$@"; do
    case "$prev" in
        -l) label="$arg" ;;
        -R) max_len="$arg" ;;
    esac
    case "$arg" in
        -6) ip_ver=6 ;;
    esac
    prev="$arg"
    object="$arg"
done

emit() {
    printf '{"%s": [%s]}\n' "$label" "$1"
}

case "$label" in
    asn_list)
        case "$object" in
            AS-M90-ONE|AS64500)   emit "64500" ;;
            AS-M90-TWO|AS64501)   emit "64501" ;;
            AS-M90-THREE|AS64502) emit "64502" ;;
            *) echo "bgpq4-stub: unknown ASN-mode object: $object" >&2; exit 1 ;;
        esac
        ;;
    prefix_list)
        if [ "$ip_ver" = "6" ]; then
            emit ""
            exit 0
        fi
        if [ -n "$max_len" ]; then
            case "$object" in
                AS-M90-ONE|AS64500)
                    emit "{\"prefix\": \"198.51.100.0/24\", \"exact\": false, \"greater-equal\": 24, \"less-equal\": $max_len}, {\"prefix\": \"203.0.113.0/26\", \"exact\": false, \"greater-equal\": 26, \"less-equal\": $max_len}" ;;
                AS-M90-TWO|AS64501)
                    emit "{\"prefix\": \"203.0.113.128/25\", \"exact\": false, \"greater-equal\": 25, \"less-equal\": $max_len}" ;;
                AS-M90-THREE|AS64502)
                    emit "{\"prefix\": \"203.0.113.64/26\", \"exact\": false, \"greater-equal\": 26, \"less-equal\": $max_len}" ;;
                *) echo "bgpq4-stub: unknown prefix-mode object: $object" >&2; exit 1 ;;
            esac
        else
            case "$object" in
                AS-M90-ONE|AS64500)
                    emit '{"prefix": "198.51.100.0/24", "exact": true}, {"prefix": "203.0.113.0/26", "exact": false, "greater-equal": 26, "less-equal": 28}' ;;
                AS-M90-TWO|AS64501)
                    emit '{"prefix": "203.0.113.128/25", "exact": true}' ;;
                AS-M90-THREE|AS64502)
                    emit '{"prefix": "203.0.113.64/26", "exact": true}' ;;
                *) echo "bgpq4-stub: unknown prefix-mode object: $object" >&2; exit 1 ;;
            esac
        fi
        ;;
    *)
        echo "bgpq4-stub: no -l label in query: $*" >&2
        exit 1
        ;;
esac
