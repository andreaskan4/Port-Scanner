#!/bin/bash
# Two pretend computers joined by a cable: "us" (10.9.0.1), which gets the firewall rules
# from standard input, and "them" (10.9.0.2). Run inside: unshare -rn
command -v nft python3 ip nsenter >/dev/null || { echo "needs nft, python3, ip and nsenter" >&2; exit 77; }
set -e
rules=$(cat)

unshare -n sleep 60 & them=$!
trap 'kill $(jobs -p) 2>/dev/null' EXIT
until [ "$(readlink /proc/$them/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do sleep 0.05; done
on_them() { nsenter -t "$them" -n "$@"; }

ip link set lo up
ip link add cable0 type veth peer name cable1 netns "$them"
ip addr add 10.9.0.1/24 dev cable0 && ip link set cable0 up
on_them ip addr add 10.9.0.2/24 dev cable1 && on_them ip link set cable1 up

server='
import socket, sys, threading
def tcp(port):
    s = socket.create_server(("0.0.0.0", port))
    while True: s.accept()[0].sendall(b"hi")
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 9000))
    while True: s.sendto(b"hi", s.recvfrom(9)[1])
for p in (8001, 8002): threading.Thread(target=tcp, args=(p,)).start()
udp()'
client='
import socket, sys
kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
s.settimeout(1)
try:
    s.connect((host, port))
    if kind == "udp": s.send(b"x")
    print("yes" if s.recv(2) == b"hi" else "no")
except OSError: print("no")'

# Started directly, not through on_them, so that the trap above stops the servers themselves
python3 -c "$server" >/dev/null 2>&1 &
nsenter -t "$them" -n python3 -c "$server" >/dev/null 2>&1 &
sleep 1

# Without rules everything must connect, or the checks below would prove nothing.
for port in 8001 8002; do
    [ "$(on_them python3 -c "$client" tcp 10.9.0.1 $port)" = yes ] || { echo "lab network is broken" >&2; exit 1; }
done

nft -f - <<<"$rules"
nft -f - <<<"$rules"   # loading twice must work too

echo "8001=$(on_them python3 -c "$client" tcp 10.9.0.1 8001)" \
     "8002=$(on_them python3 -c "$client" tcp 10.9.0.1 8002)" \
     "local=$(python3 -c "$client" tcp 10.9.0.1 8001)" \
     "outgoing=$(python3 -c "$client" tcp 10.9.0.2 8001)" \
     "udp=$(python3 -c "$client" udp 10.9.0.2 9000)"
