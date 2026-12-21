#!/bin/sh
# M104 ASPA leg — canned bgpq4 replacement for the ASPA corpus.
#
# The ASPA paths carry documentation origin ASNs 64502/64503/64504, so the
# client's AS-SET exports those origins alongside AS64500. The prefix set is
# 198.51.100.0/24 with more-specifics through the requested max length so the
# /32 blackhole-bypass route is covered.
label=""
ip_ver=4
max_len="32"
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
            AS-M90-ONE|AS64500|AS64501|AS64502)
                emit "64500, 64502, 64503, 64504" ;;
            *) echo "bgpq4-stub: unknown ASN-mode object: $object" >&2; exit 1 ;;
        esac
        ;;
    prefix_list)
        if [ "$ip_ver" = "6" ]; then
            emit ""
            exit 0
        fi
        case "$object" in
            AS-M90-ONE|AS64500|AS64501|AS64502)
                emit "{\"prefix\": \"198.51.100.0/24\", \"exact\": false, \"greater-equal\": 24, \"less-equal\": $max_len}" ;;
            *) echo "bgpq4-stub: unknown prefix-mode object: $object" >&2; exit 1 ;;
        esac
        ;;
    *)
        echo "bgpq4-stub: no -l label in query: $*" >&2
        exit 1
        ;;
esac
