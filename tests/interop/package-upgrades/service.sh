#!/usr/bin/env bash
# Disposable, isolated systemd guest with an inactive Debian package. Needs Docker, OpenSSL and python:3-slim.
set -euo pipefail
box=${1:?supply the container name}
guest() { docker exec -i "$box" bash -seuo pipefail -- "$@"; }
keys=$(mktemp -d); cd "$keys"
trap 'rm -rf "$keys"' EXIT
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -x509 -subj /CN=CA -keyout ca.key -out ca.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=lab -keyout lab.key -out req
openssl x509 -req -in req -CA ca.pem -CAkey ca.key -out lab.pem -extfile <(echo subjectAltName=IP:127.0.0.1)
tar cf - lab.key lab.pem ca.pem | docker exec -i "$box" tar --no-same-owner -xf - -C /etc/rustbgpd
guest <<'SETUP'
cd /etc/rustbgpd
chown rustbgpd:rustbgpd lab.key; chmod 600 lab.key
ip link add fib0 type dummy; ip addr add 192.0.2.1/24 dev fib0; ip link set fib0 up
# Debian 12 opens StandardOutput before setting up LogsDirectory.
mkdir -p /etc/systemd/system/rustbgpd.service.d /var/log/pu26-service
cat >/etc/systemd/system/rustbgpd.service.d/site.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/bin/rustbgpd --runtime-state-dir /var/lib/rustbgpd /etc/rustbgpd/site.toml
LogsDirectory=pu26-service
StandardOutput=append:/var/log/pu26-service/bgp.log
UNIT
sed '/^\[\[neighbors\]\]/,$d; /listen_port =/a listen_addresses = ["127.0.0.1"]
s/127.0.0.1:9179/127.0.0.9:9179/' config.toml >base
cat >>base <<'CONFIG'
[global.telemetry.grpc_uds]
path = "/run/rustbgpd/site.sock"
[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
tls_client_ca_file = "/etc/rustbgpd/ca.pem"
tls_cert_file = "/etc/rustbgpd/lab.pem"
tls_key_file = "/etc/rustbgpd/lab.key"
[security.grpc.roles]
lab = "operator"
[[bfd_profiles]]
name = "fast"
CONFIG
SETUP
for phase in stock fib; do
    guest "$phase" <<'START'
cd /etc/rustbgpd; cp base site.toml
d=/etc/systemd/system/rustbgpd.service.d
n=1025
if [[ $1 == fib ]]; then
    n=2; install -m644 /usr/share/doc/rustbgpd/examples/rustbgpd-dataplane.conf "$d/"
    printf '[[fib_tables]]\nname="edge"\ntable_id=1000\nmetric=200\nfamilies=["ipv4_unicast"]\nallowed_neighbors=["127.1.0.1"]\n' >>site.toml
fi
for ((i=1;i<=n;i++)); do
    printf '[[neighbors]]\naddress="127.1.%d.%d"\nremote_asn=65002\n' "$((i/256))" "$((i%256))"
done >>site.toml
echo 'bfd={profile="fast"}' >>site.toml
systemctl daemon-reload; systemctl start rustbgpd
systemctl show rustbgpd -p Type -p NotifyAccess -p WatchdogUSec -p TimeoutStopUSec -p LimitNOFILESoft -p TasksMax
pid=$(systemctl show rustbgpd -p MainPID --value)
[[ $(systemctl show rustbgpd -p Type --value) == notify && $(stat -c %U /proc/"$pid") == rustbgpd ]]
touch /tmp/pu26-service-marker /home/pu26-service-marker
nsenter -t "$pid" -m -- bash -c '[[ ! -e /tmp/pu26-service-marker && ! -e /home/pu26-service-marker ]]'
caps=0400; if [[ $1 == fib ]]; then caps=1400; fi
awk -v cap="$caps" '/^Cap(Eff|Bnd|Amb):/ || /^NoNewPrivs:/ {print; if ($2 == ($1=="NoNewPrivs:"?1:cap)) n++} END {exit n!=4}' /proc/"$pid"/status
awk '$5 ~ /^\/(etc\/rustbgpd|var\/lib\/rustbgpd|run\/rustbgpd)?$/ {print $5,$6; if ($6 ~ ($5=="/"?"^ro,":"^rw,")) n++} END {exit n!=4}' /proc/"$pid"/mountinfo
curl -fsS http://127.0.0.9:9179/readyz
rbgp -s https://127.0.0.1:50051 --tls-ca ca.pem --tls-cert lab.pem --tls-key lab.key health
ss -ulnp | grep ':3784 '
START
    docker run --rm -i --ulimit nofile=8192:8192 --name "pu26-service-peers-$$" --network "container:$box" python:3-slim python - "$phase" <<'PY' | (
import socket, struct, sys
phase = sys.argv[1]
def msg(kind, payload=b''):
    return b'\xff'*16 + struct.pack('!HB',19+len(payload),kind) + payload
peers = []
for i in range(1, 3 if phase == 'fib' else 1026):
    addr = f'127.1.{i//256}.{i%256}'
    s = socket.create_connection(('127.0.0.1',179), 3, (addr,0))
    s.sendall(msg(1,struct.pack('!BHHIB',4,65002,0,0x0a000000+i,0))+msg(4))
    assert s.recv(19,socket.MSG_WAITALL)[18:] == b'\x01'
    peers.append(s)
# Answer the last neighbor's single-hop BFD control packet in this shared network namespace.
rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
rx.bind((addr,0)); rx.settimeout(5)
packet, source = rx.recvfrom(1500)
assert packet[22:24] == struct.pack('!H',3784)
tx = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
tx.bind((addr,50001)); tx.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,255)
tx.sendto(struct.pack('!BBBBI4sIII',32,128,3,24,1,packet[32:36],10000000,1000000,0),(source[0],3784))
if phase == 'fib':
    attrs = bytes.fromhex('40010100 4002040201fdea 400304c0000202')
    for i in range(256):
        nlri = b''.join(bytes([24,10,i,j]) for j in range(256))
        peers[1].sendall(msg(2,struct.pack('!HH',0,len(attrs))+attrs+nlri))
    peers[0].sendall(msg(2,struct.pack('!HH',0,len(attrs))+attrs+bytes([24,203,0,113])))
print(len(peers), flush=True)
peers[0].settimeout(90)
while peers[0].recv(65536): pass
PY
    read -r opened; guest "$phase" "$opened" <<'CHECK'
trap 'systemctl stop rustbgpd' ERR
export RUSTBGPD_ADDR=unix:///run/rustbgpd/site.sock
show() { systemctl show rustbgpd -p "$1" --value; }
pid=$(show MainPID); tick=$(show WatchdogTimestampMonotonic)
echo "tasks=$(ls /proc/"$pid"/task | wc -l) fds=$(ls /proc/"$pid"/fd | wc -l)"; grep 'open files' /proc/"$pid"/limits
for i in {1..60}; do
    curl -fsS http://127.0.0.9:9179/metrics >/tmp/metrics
    up=$(grep -c '^bgp_peer_session_established{.*} 1$' /tmp/metrics || :)
    if [[ $up == "$2" ]] && grep -q '^bfd_session_up{.*} 1$' /tmp/metrics; then
        [[ $1 == fib ]] || break
        grep -q '^bgp_rib_loc_prefixes{.*ipv4_unicast.*} 65537$' /tmp/metrics &&
            ip -4 route show table 1000 proto bgp 2>/dev/null | grep -q '203.0.113.0/24 via 192.0.2.2' && break
    fi
    sleep .5
done
echo "Established=$up"; [[ $up == "$2" ]]
rbgp bfd; grep '^bfd_session_up{.*} 1$' /tmp/metrics; test -s /var/log/pu26-service/bgp.log
for mode in live pre; do
    args=(); if [[ $mode == pre ]]; then args=(--pre-upgrade /etc/rustbgpd/site.toml); fi
    rc=0; timeout 30 rbgp doctor --output "/tmp/$1-$mode.tgz" "${args[@]}" || rc=$?
    echo "$1 doctor $mode rc=$rc"; [[ $rc == 0 ]]
done
for i in {1..16}; do [[ $(show WatchdogTimestampMonotonic) -gt $tick ]] && break; sleep 1; done
echo "watchdog $tick -> $(show WatchdogTimestampMonotonic)"; [[ $(show WatchdogTimestampMonotonic) -gt $tick ]]
if [[ $1 == fib ]]; then
    curl -fsS http://127.0.0.9:9179/metrics | grep '^bgp_rib_loc_prefixes{.*ipv4_unicast.*} 65537$'
    ip -4 route show table 1000 proto bgp | grep '203.0.113.0/24 via 192.0.2.2'
fi
time systemctl stop rustbgpd
[[ $(show Result) == success && $(show ExecMainStatus) == 0 ]]
CHECK
    )
done
