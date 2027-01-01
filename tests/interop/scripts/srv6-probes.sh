# shellcheck shell=bash
# A failed exec is not evidence of either process exit or packet loss.
process_gone() {
  # shellcheck disable=SC2016 # evaluated inside the container
  timeout 5 docker exec "$1" sh -ec 'test -d /proc/self && test ! -d "/proc/$1"' sh "$2"
}

ping_unanswered() { # container namespace family src dst
  local host=$1 ns=$2 family=$3 src=$4 dst=$5
  local -a command=() flags=()
  if [[ -n $ns ]]; then command=(ip netns exec "$ns"); fi
  if [[ $family == v6 ]]; then flags=(-6); fi
  # Only the ping process can report no replies. Require a packet sent.
  # shellcheck disable=SC2016 # evaluated inside the container
  timeout 8 docker exec "$host" "${command[@]}" sh -c '
    out=$(LC_ALL=C ping "$@" 2>&1)
    [ "$?" = 1 ] && printf "%s\n" "$out" | grep -Eq "^1 packets? transmitted, 0 (packets )?received"
  ' sh "${flags[@]}" -c 1 -W 2 -I "$src" "$dst"
}

route_listing_absent() { # destination listing-command args...
  local dest=$1 out
  shift
  out=$("$@") || return 1
  awk -v dest="$dest" '$1 == dest { exit 1 }' <<<"$out"
}
