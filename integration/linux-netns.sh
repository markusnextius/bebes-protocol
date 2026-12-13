#!/usr/bin/env bash
# End-to-end IPv4/TUN check for an isolated Linux test VM. No external endpoint.
set -euo pipefail
umask 077

fail() { echo "FAIL: $*" >&2; exit 1; }
[[ $# -ge 1 && $# -le 2 ]] || fail "usage: $0 /path/to/linux-bebes [tcp|h2-pq|quic-pq|accounts]"
mode=${2:-tcp}
transport=$mode
client_ip=10.77.0.2
gateway_ip=10.77.0.1
socket_type=t
if [[ $mode == quic-pq ]]; then client_ip=10.203.77.2; gateway_ip=10.203.77.1; socket_type=u; fi
prefix=30
if [[ $mode == accounts ]]; then transport=tcp; prefix=24; fi
[[ $transport == tcp || $transport == h2-pq || $transport == quic-pq ]] || fail "unknown transport"
[[ $(uname -s) == Linux && $EUID == 0 ]] || fail "run as root on Linux"
[[ -c /dev/net/tun ]] || fail "/dev/net/tun unavailable"
for tool in ip ss openssl python3 curl sysctl cmp mktemp; do
    command -v "$tool" >/dev/null || fail "$tool unavailable"
done
binary=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1")
[[ -f "$binary" && -x "$binary" ]] || fail "provide an executable Bebes Linux binary"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/bebes-netns.XXXXXXXX")
tmp=$(cd "$tmp" && pwd -P)
suffix=${tmp##*.}
client="bbcli-$suffix"
gateway="bbgw-$suffix"
origin="bbweb-$suffix"
owned=()

cleanup() {
    local ns pid attempt live
    trap - EXIT INT TERM
    set +e
    for ns in "${owned[@]}"; do
        for pid in $(ip netns pids "$ns"); do kill -TERM "$pid" 2>/dev/null; done
    done
    for ((attempt = 0; attempt < 20; attempt++)); do
        live=""
        for ns in "${owned[@]}"; do live+="$(ip netns pids "$ns")"; done
        [[ -z $live ]] && break
        sleep 0.1
    done
    for ns in "${owned[@]}"; do
        for pid in $(ip netns pids "$ns"); do kill -KILL "$pid" 2>/dev/null; done
    done
    wait
    for ns in "${owned[@]}"; do ip netns del "$ns"; done
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for ns in "$client" "$gateway" "$origin"; do
    ip netns add "$ns"
    owned+=("$ns")
    ip -n "$ns" link set lo up
done

# Underlay (client to gateway) and origin network use separate veth pairs.
# Both ends of each pair are created directly in our namespaces.
ip -n "$gateway" link add under type veth peer name uplink netns "$client"
ip -n "$gateway" link add transit type veth peer name edge netns "$origin"
ip -n "$gateway" addr add 192.0.2.2/30 dev under
ip -n "$client" addr add 192.0.2.1/30 dev uplink
ip -n "$gateway" addr add 198.51.100.1/30 dev transit
ip -n "$origin" addr add 198.51.100.2/30 dev edge
ip -n "$gateway" link set under up
ip -n "$client" link set uplink up
ip -n "$gateway" link set transit up
ip -n "$origin" link set edge up

for ns in "$client" "$gateway"; do
    ip -n "$ns" tuntap add dev bb0 mode tun
    ip -n "$ns" link set bb0 mtu 1400 up
done
ip -n "$gateway" addr add "$gateway_ip/$prefix" dev bb0
ip -n "$client" addr add "$client_ip/$prefix" dev bb0
ip -n "$client" route add 198.51.100.2/32 dev bb0 src "$client_ip"
ip -n "$origin" route add "$client_ip/32" via 198.51.100.1 dev edge
ip netns exec "$gateway" sysctl -qw net.ipv4.ip_forward=1
[[ " $(ip -n "$client" -4 route get 198.51.100.2) " == *" dev bb0 "* ]] || fail "origin route bypasses tunnel"

# Generate short-lived credentials for this test only. A numeric subjectAltName
# is necessary because the test uses literal addresses and no DNS service.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Bebes isolated test CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
    -keyout "$tmp/ca.key" -out "$tmp/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Bebes isolated gateway' \
    -keyout "$tmp/gw.key" -out "$tmp/gw.csr" >/dev/null 2>&1
cat >"$tmp/extensions" <<'EOF'
subjectAltName=IP:192.0.2.2
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in "$tmp/gw.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" \
    -set_serial 2 -days 1 -extfile "$tmp/extensions" -out "$tmp/gw.crt" >/dev/null 2>&1
if [[ $mode == accounts ]]; then
    "$binary" issue -users "$tmp/users" -user 1001 -endpoint 192.0.2.2:8443 -profile "$tmp/client.link"
    gateway_auth=(-users "$tmp/users" -pool 10.77.0.0/24)
else
    "$binary" provision -transport "$transport" -endpoint 192.0.2.2:8443 -profile "$tmp/client.link"
    gateway_auth=(-profile "$tmp/client.link")
fi

python3 - "$tmp" <<'PY'
from pathlib import Path
from hashlib import sha256
import os, sys
root = Path(sys.argv[1])
(root / "download").write_bytes(os.urandom(256 * 1024))
upload = os.urandom(256 * 1024)
(root / "upload").write_bytes(upload)
(root / "upload.sha256").write_text(sha256(upload).hexdigest())
PY
cat >"$tmp/origin.py" <<'PY'
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

root = Path(sys.argv[1])
download = (root / "download").read_bytes()
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass
    def reply(self, data):
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if self.client_address[0] != sys.argv[2] or self.path != "/download":
            return self.send_error(403)
        self.reply(download)
    def do_POST(self):
        if self.client_address[0] != sys.argv[2] or self.path != "/upload":
            return self.send_error(403)
        if self.headers.get("Content-Length") != str(256 * 1024):
            return self.send_error(400)
        data = self.rfile.read(256 * 1024)
        if len(data) != 256 * 1024:
            return self.send_error(400)
        self.reply(sha256(data).hexdigest().encode("ascii"))

ThreadingHTTPServer(("198.51.100.2", 18080), Handler).serve_forever()
PY

wait_listener() {
    local ns=$1 port=$2 pid=$3 i sockets
    for ((i = 0; i < 60; i++)); do
        kill -0 "$pid" 2>/dev/null || fail "listener on port $port exited"
        sockets=$(ip netns exec "$ns" ss -Hln"${4:-t}" "sport = :$port")
        [[ -z "$sockets" ]] || return 0
        sleep 0.1
    done
    fail "listener on port $port timed out"
}
ip netns exec "$origin" python3 "$tmp/origin.py" "$tmp" "$client_ip" >"$tmp/http.log" 2>&1 &
wait_listener "$origin" 18080 "$!"
ip netns exec "$gateway" "$binary" server -transport "$transport" -listen 192.0.2.2:8443 -tun bb0 \
    -cert "$tmp/gw.crt" -key "$tmp/gw.key" "${gateway_auth[@]}" >"$tmp/server.log" 2>&1 &
wait_listener "$gateway" 8443 "$!" "$socket_type"
if [[ $mode == accounts ]]; then
    "$binary" issue -users "$tmp/users" -user 1002 -endpoint 192.0.2.2:8443 -profile "$tmp/second.link"
fi
ip netns exec "$client" "$binary" client -transport "$transport" -tun bb0 -ca "$tmp/ca.crt" \
    -profile "$tmp/client.link" >"$tmp/client.log" 2>&1 &
client_pid=$!

# No retries or alternate path for the measured transfers. Wait for the TUN
# queues to be attached first; Linux sets the carrier when userspace attaches.
ready=0
for ((i = 0; i < 100; i++)); do
    kill -0 "$client_pid" 2>/dev/null || fail "VPN client exited before becoming ready"
    client_link=$(ip -n "$client" -o link show dev bb0)
    gateway_link=$(ip -n "$gateway" -o link show dev bb0)
    if [[ "$client_link" == *LOWER_UP* && "$gateway_link" == *LOWER_UP* ]]; then
        ready=1; break
    fi
    sleep 0.1
done
[[ $ready == 1 ]] || fail "timed out waiting for authenticated TUN devices"

# Outer link byte counters include both directions, Ethernet headers, TCP
# acknowledgments, and the HTTP requests carried inside the tunnel.
outer_bytes() {
    ip -n "$client" -j -s link show dev uplink | python3 -c 'import json,sys; dev=json.load(sys.stdin)[0]; s=dev.get("stats64") or dev["stats"]; print(s["rx"]["bytes"] + s["tx"]["bytes"])'
}
outer_start=$(outer_bytes)
http=(ip netns exec "$client" curl -q --noproxy '*' --silent --show-error --fail --max-time 15)
"${http[@]}" http://198.51.100.2:18080/download --output "$tmp/received"
cmp -s "$tmp/download" "$tmp/received" || fail "download length or contents differed"
"${http[@]}" --data-binary "@$tmp/upload" http://198.51.100.2:18080/upload --output "$tmp/receipt"
cmp -s "$tmp/upload.sha256" "$tmp/receipt" || fail "origin upload digest differed"
outer_end=$(outer_bytes)
if [[ $transport == quic-pq ]]; then
    grep -F "quic-pq admitted: QUIC v1, TLS 1.3, X25519MLKEM768, READY" "$tmp/client.log" || fail "QUIC admission not confirmed"
elif [[ $transport == h2-pq ]]; then
    grep -F "h2-pq admitted: h2, TLS 1.3, X25519MLKEM768," "$tmp/client.log" || fail "hybrid negotiation not confirmed"
fi
echo "Measured transfer: outer link $((outer_end - outer_start)) bytes for 524288 file bytes, transport=$transport"
echo "PASS: Linux client and gateway TUN, TLS 1.3, $transport, 262144 bytes verified both ways"

if [[ $mode == accounts ]]; then
    second=(ip netns exec "$client" "$binary" probe -ca "$tmp/ca.crt" -profile "$tmp/second.link")
    admitted=0
    for ((i = 0; i < 40; i++)); do
        if "${second[@]}" >/dev/null 2>&1; then admitted=1; break; fi
        sleep 0.1
    done
    [[ $admitted == 1 ]] || fail "second user could not connect while first was active"
    "$binary" revoke -users "$tmp/users" -user 1001
    for ((i = 0; i < 50; i++)); do
        kill -0 "$client_pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$client_pid" 2>/dev/null; then fail "revoked connection still active"; fi
    if ip netns exec "$client" "$binary" probe -ca "$tmp/ca.crt" -profile "$tmp/client.link" >/dev/null 2>&1; then
        fail "revoked user could reconnect"
    fi
    "${second[@]}" || fail "other account stopped working"
    echo "PASS: active registry, revocation and surviving account"
fi
