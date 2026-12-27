#!/usr/bin/env bash
# Run from the checkout with an absolute directory of extracted release assets.
set -euo pipefail
[[ ${1:-} = /* && -d $1 ]] || { echo 'usage: installer.sh /absolute/asset-root' >&2; exit 2; }
docker run --rm -i --network none --name "pu26-installer-$$" \
    -v "$1:/assets:ro" -v "$PWD/packaging/install.sh:/install.sh:ro" rust:1.95-bookworm bash -eu <<'LAB'
# Mirror the release URLs on loopback. Keep the original Content-Length on disconnect.
cd /assets
python3 - <<'PY' &
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
class Mirror(SimpleHTTPRequestHandler):
    def copyfile(self, src, dst):
        if self.path.endswith('.deb') and Path('/tmp/cut').exists():
            dst.write(src.read(1024))
        else:
            super().copyfile(src, dst)
server = HTTPServer(('127.0.0.1', 8080), Mirror)
Path('/tmp/ready').touch()
server.serve_forever()
PY
server=$!
until test -e /tmp/ready; do kill -0 "$server"; sleep .05; done
cat >/usr/local/bin/curl <<'CURL'
#!/bin/bash
set -eu
url=${!#}
base=https://github.com/lance0/rustbgpd/releases
if [[ $url == "$base/latest" ]]; then echo "$base/tag/v0.90.4"; exit; fi
path=${url#"$base/download/v"}
/usr/bin/curl "${@:1:$#-1}" "http://127.0.0.1:8080/$path"
if [[ $path == *.deb && -f /tmp/bad ]]; then echo corrupt >> "${@: -2:1}"; fi
CURL
chmod +x /usr/local/bin/curl
cd /tmp
config=/etc/rustbgpd/config.toml
doctor() {
    local rc=0
    "$cli" doctor "$@" >diagnosis 2>&1 || rc=$?
    cat diagnosis; echo "doctor $* exit=$rc"
    test "$rc" = 2
    grep -Fq 'daemon unreachable' diagnosis
    if (( $# )); then grep -Fq 'evidence incomplete' diagnosis; fi
}
step() {
    local label=$1 expected=$2 version=$3 rc=0 cli=rbgp; shift 3
    echo "=== $label: $* ==="
    "$@" >out 2>&1 || rc=$?
    cat out; echo "installer exit=$rc"
    if [[ $expected == ok ]]; then test "$rc" = 0; else test "$rc" != 0; grep -Fq "$expected" out; fi
    test "$(dpkg-query -W -f='${Status} ${Version}' rustbgpd)" = "install ok installed $version"
    dpkg --audit >audit
    test ! -s audit
    if compgen -G '/tmp/tmp.*'; then exit 1; fi
    dpkg -V rustbgpd >verify
    test -z "$(grep -vF " c $config" verify)"
    if [[ -f saved ]]; then cmp saved "$config"; fi
    if [[ $label == prefix ]]; then cli=/tmp/prefix/rbgp; fi
    "$cli" --version
    doctor
    doctor --pre-upgrade "$config"
}
old=0.88.0
new=0.90.4
step fresh ok "$old" sh /install.sh --tag "v$old"
echo '# keep this edit' >> "$config"; cp "$config" saved
step same ok "$old" sh /install.sh --tag "$old"
step unprivileged 'root privileges or sudo' "$old" runuser -u nobody -- sh /install.sh
mv /usr/local/bin/curl /tmp/mirror
mv /usr/bin/curl /tmp/client
step missing-curl 'curl: not found' "$old" sh /install.sh
mv /tmp/client /usr/bin/curl
mv /tmp/mirror /usr/local/bin/curl
for tool in apt-get sha256sum; do
    mv "/usr/bin/$tool" /tmp/hidden
    step "missing-$tool" "$tool" "$old" sh /install.sh
    mv /tmp/hidden "/usr/bin/$tool"
done
touch bad
step checksum 'checksum mismatch' "$old" sh /install.sh
rm bad; touch cut
step disconnect 'could not download rustbgpd_' "$old" sh /install.sh
rm cut
step upgrade ok "$new" sh /install.sh
step prefix ok "$new" runuser -u nobody -- sh /install.sh --tag v0.89.1 --prefix /tmp/prefix
/tmp/prefix/rbgp --version | grep -F 0.89.1
step occupied 'prefix must be empty' "$new" sh /install.sh --prefix /tmp/prefix
mv /usr/bin/find /tmp/hidden
step missing-find 'cannot inspect prefix' "$new" sh /install.sh --prefix /tmp/prefix
mv /tmp/hidden /usr/bin/find
/tmp/prefix/rbgp --version | grep -F 0.89.1
step download ok "$new" sh /install.sh --tag v0.89.1 --download-only download
cmp download/*.deb /assets/0.89.1/*.deb
cmp download/*.txt /assets/0.89.1/checksums-linux-amd64.txt
LAB
