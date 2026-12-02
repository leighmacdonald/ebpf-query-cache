#!/usr/bin/env bash
# e2e harness: veth + netns topology with fake TF2 backends, the BPF program
# attached on the host-side veth ingress, and the refresh daemon warming the
# cache. Scenarios:
#   1. per-(ip,port) isolation (two backends, distinct payloads)
#   2. challenge dance fully served from cache (backend counters stay flat)
#   3. fragmented (FE FF FF FF) PLAYER response cached and re-emitted as one
#      datagram
#   4. stale entry -> pass-through to the real backend
#   5. backend A down -> B unaffected (daemon keeps B warm, A fails)
#   6. rate-limit burst -> drops + stats (shared per-source-IP bucket)
#   7. per-instance TTL: a short-ttl instance goes stale (pass-through) while
#      a long-ttl instance stays fresh (served from cache)
#   8. scale: N game instances (fake backends) cached, isolated, and served
#      from cache simultaneously; `status` reports count/capacity + names
#   9. prometheus /metrics endpoint: scrape the daemon, check families +
#      backend health, and watch a BPF counter advance across two scrapes
#   10. plugin control endpoint: a POST from the SourceMod/SteamWorks plugin
#      triggers an immediate cache refresh (no pass-through, no stale window)
#
# Requires: root (CAP_BPF/CAP_NET_ADMIN), kernel >= 5.2 (BTF + netlink
# clsact attach), python3, and a mounted bpffs at /sys/fs/bpf (pins).
# The a2scache binary is located via $A2SCACHE_BIN or the usual build
# outputs.
set -euo pipefail

# env_logger defaults to error-level without RUST_LOG; the harness greps the
# daemon log for info/warn lines.
export RUST_LOG=${RUST_LOG:-info}

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

[ "$(id -u)" = 0 ] || {
	echo "e2e: must run as root (CAP_BPF/CAP_NET_ADMIN)" >&2
	exit 1
}

KERN=$(uname -r)
if ! [ "$(printf '%s\n5.2\n' "$KERN" | sort -V | head -1)" = "5.2" ]; then
	echo "e2e: kernel $KERN < 5.2 (BTF + netlink clsact attach)" >&2
	exit 1
fi

BIN=${A2SCACHE_BIN:-}
if [ -z "$BIN" ]; then
	for c in "$REPO_ROOT/.tmp/cargo-target/release/a2scache" "$REPO_ROOT/result/bin/a2scache"; do
		if [ -x "$c" ]; then
			BIN=$c
			break
		fi
	done
fi
[ -n "$BIN" ] || {
	echo "e2e: no a2scache binary (set A2SCACHE_BIN)" >&2
	exit 1
}
echo "e2e: using binary $BIN"

NS=a2sctest
VH=a2s-h
VT=a2s-t
IP_H=10.200.1.1
IP_T=10.200.1.2
# Backend ports. Deliberately distinct from 27015/27016 first (a real srcds
# may bind 0.0.0.0:27015 on the same host). Host firewalls may drop INPUT
# UDP to arbitrary ports (NixOS default-deny), which would silently kill
# scenario 4's pass-through replies, so the harness probes each candidate
# pair with a real datagram dance before using it (below); the fallback
# pair uses the standard A2S port and the GBANS port, the ones such
# firewalls typically whitelist for game-adjacent traffic.
PORT_A=27115
PORT_B=27116
PORT_PAIRS=("27115 27116" "27015 27715")
TTL=8

SCRATCH=$(mktemp -d /tmp/a2scache-e2e.XXXXXX)
# BPF_OBJ_PIN requires the parent directory to be a bpffs mount, so the pin
# dir must live under /sys/fs/bpf (not the /tmp scratch dir).
PINS=/sys/fs/bpf/a2scache-e2e
DAEMON_PID=""
FAKE_A_PID=""
FAKE_B_PID=""

cleanup() {
	local rc=$?
	[ -n "$DAEMON_PID" ] && kill "$DAEMON_PID" 2>/dev/null || true
	[ -n "$FAKE_A_PID" ] && kill "$FAKE_A_PID" 2>/dev/null || true
	[ -n "$FAKE_B_PID" ] && kill "$FAKE_B_PID" 2>/dev/null || true
	[ -n "${SCALE_PIDS:-}" ] && kill $SCALE_PIDS 2>/dev/null || true
	wait 2>/dev/null || true
	"$BIN" clean "$VH" --pin-dir "$PINS" >/dev/null 2>&1 || true
	rm -rf "$PINS" 2>/dev/null || true
	ip link del "$VH" 2>/dev/null || true
	ip netns del "$NS" 2>/dev/null || true
	rm -rf "$SCRATCH"
	return "$rc"
}
trap cleanup EXIT

PASS=0
FAIL=0
check() {
	local desc=$1
	shift
	if "$@"; then
		echo "  PASS: $desc"
		PASS=$((PASS + 1))
	else
		echo "  FAIL: $desc"
		FAIL=$((FAIL + 1))
	fi
}

# Run the client inside the netns; record pass/fail (safe under set -e).
check_client() {
	local desc=$1
	shift
	if ip netns exec "$NS" python3 "$SCRIPT_DIR/client.py" "$@"; then
		echo "  PASS: $desc"
		PASS=$((PASS + 1))
	else
		echo "  FAIL: $desc"
		FAIL=$((FAIL + 1))
	fi
}

stop_daemon() {
	if [ -n "$DAEMON_PID" ]; then
		kill "$DAEMON_PID" 2>/dev/null || true
		wait "$DAEMON_PID" 2>/dev/null || true
		DAEMON_PID=""
	fi
}

snap_stats() { "$BIN" stats --pin-dir "$PINS" --json >"$1"; }

delta() {
	python3 -c '
import json, sys
a = json.load(open(sys.argv[1]))
b = json.load(open(sys.argv[2]))
print(b[sys.argv[3]] - a[sys.argv[3]])' "$1" "$2" "$3"
}

cnt() { cat "$1" 2>/dev/null || echo 0; }

# PIDs of the scenario-8 scale fake servers (all killed by `cleanup`).
SCALE_PIDS=""

echo "e2e: cleaning stale smoke-test state (a2ssmoke netns / veth-h)"
ip netns del a2ssmoke 2>/dev/null || true
ip link del veth-h 2>/dev/null || true
ip netns del "$NS" 2>/dev/null || true
ip link del "$VH" 2>/dev/null || true

echo "e2e: building topology: $VH (host, $IP_H/24) <-> $VT (netns $NS, $IP_T/24)"
ip netns add "$NS"
ip link add "$VH" type veth peer name "$VT"
ip link set "$VT" netns "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$IP_T/24" dev "$VT"
ip netns exec "$NS" ip link set "$VT" up
ip netns exec "$NS" ip route add default via "$IP_H"
ip addr add "$IP_H/24" dev "$VH"
ip link set "$VH" up

# --- port reachability probe ------------------------------------------------
# Pass-through replies from the backends traverse the host's INPUT chain. A
# host firewall that drops INPUT UDP to arbitrary ports (e.g. NixOS
# default-deny) would silently eat scenario 4's stale query. Probe each
# candidate pair with a real unchallenged-INFO dance from the netns (BPF is
# not attached yet, so this is a pure netns->veth->host-IP-stack round trip)
# and use the first pair that completes.
probe_port() {
	local port=$1 pid ok=1
	python3 "$SCRIPT_DIR/fake_server.py" --bind "$IP_H" --port "$port" \
		--name probe --players 1 --counter "$SCRATCH/probe-cnt" \
		>"$SCRATCH/probe.log" 2>&1 &
	pid=$!
	sleep 0.3
	if ! kill -0 "$pid" 2>/dev/null; then
		return 1 # bind failed (port already in use on $IP_H)
	fi
	ip netns exec "$NS" python3 "$SCRIPT_DIR/client.py" info "$IP_H:$port" \
		--timeout 2 >/dev/null 2>&1 || ok=0
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	[ "$ok" = 1 ]
}

PICKED=0
for pair in "${PORT_PAIRS[@]}"; do
	read -r PA PB <<<"$pair"
	if probe_port "$PA" && probe_port "$PB"; then
		PORT_A=$PA
		PORT_B=$PB
		PICKED=1
		break
	fi
done
[ "$PICKED" = 1 ] || {
	echo "e2e: no reachable A2S port pair (host firewall dropping INPUT UDP?)" >&2
	exit 1
}
echo "e2e: backend ports $PORT_A / $PORT_B (probe ok)"

echo "e2e: starting fake TF2 backends on $IP_H"
python3 "$SCRIPT_DIR/fake_server.py" --bind "$IP_H" --port "$PORT_A" \
	--name FakeServerAlpha --players 2 --player-prefix Alpha \
	--counter "$SCRATCH/counter-a" >"$SCRATCH/fake-a.log" 2>&1 &
FAKE_A_PID=$!
python3 "$SCRIPT_DIR/fake_server.py" --bind "$IP_H" --port "$PORT_B" \
	--name FakeServerBeta --players 30 --player-prefix Beta --fragment --chunk 300 \
	--counter "$SCRATCH/counter-b" >"$SCRATCH/fake-b.log" 2>&1 &
FAKE_B_PID=$!
sleep 0.5
if ! kill -0 "$FAKE_A_PID" 2>/dev/null || ! kill -0 "$FAKE_B_PID" 2>/dev/null; then
	echo "e2e: fake server failed to start"
	cat "$SCRATCH"/fake-*.log
	exit 1
fi

echo "e2e: attaching a2scache on $VH (ttl ${TTL}s)"
"$BIN" attach "$VH" --pin-dir "$PINS" --ttl-sec "$TTL"

cat >"$SCRATCH/daemon.toml" <<EOF
[bpf]
pin_dir = "$PINS"

[defaults]
ttl_secs = $TTL
interval_secs = 2
timeout_ms = 1000
per_ip_capacity = 5000
per_ip_refill_per_s = 5000
global_capacity = 100000
global_refill_per_s = 50000

[[server]]
ip = "$IP_H"
port = $PORT_A

[[server]]
ip = "$IP_H"
port = $PORT_B
EOF

echo "e2e: starting refresh daemon"
"$BIN" serve --config "$SCRATCH/daemon.toml" >"$SCRATCH/daemon.log" 2>&1 &
DAEMON_PID=$!

wait_warm() {
	local min=${1:-2} log=${2:-"$SCRATCH/daemon.log"}
	local i out ni np
	for i in $(seq 1 60); do
		out=$("$BIN" status --pin-dir "$PINS" 2>/dev/null || true)
		ni=$(grep -c 'info_len=[1-9]' <<<"$out" || true)
		np=$(grep -c 'player_len=[1-9]' <<<"$out" || true)
		if [ "${ni:-0}" -ge "$min" ] && [ "${np:-0}" -ge "$min" ]; then
			echo "e2e: $min instance(s) warmed after ~$((i / 2))s"
			return 0
		fi
		sleep 0.5
	done
	echo "e2e: only ${ni:-0}/${min} instances warmed (need $min with INFO + PLAYER)"
	"$BIN" status --pin-dir "$PINS" || true
	tail -20 "$log"
	return 1
}
wait_warm

# ---------------------------------------------------------------------------
echo
echo "== 1-3. challenge dance served from cache (isolation, fragments)"
stop_daemon
sleep 0.3
CA=$(cnt "$SCRATCH/counter-a")
CB=$(cnt "$SCRATCH/counter-b")
snap_stats "$SCRATCH/s1"

check_client "INFO A served from cache (name/appid/players)" info "$IP_H:$PORT_A" \
	--expect-name FakeServerAlpha --players-count 2
check_client "PLAYER A served from cache" players "$IP_H:$PORT_A" \
	--players-count 2 --name-prefix Alpha --expect-single
check_client "INFO B served from cache (distinct entry)" info "$IP_H:$PORT_B" \
	--expect-name FakeServerBeta --players-count 30
check_client "PLAYER B fragmented response re-emitted as one datagram" players \
	"$IP_H:$PORT_B" --players-count 30 --name-prefix Beta --expect-single

snap_stats "$SCRATCH/s2"
check "served_info == 2" test "$(delta "$SCRATCH/s1" "$SCRATCH/s2" served_info)" -eq 2
check "served_player == 2" test "$(delta "$SCRATCH/s1" "$SCRATCH/s2" served_player)" -eq 2
check "sent_challenge_info == 2" test "$(delta "$SCRATCH/s1" "$SCRATCH/s2" sent_challenge_info)" -eq 2
check "sent_challenge_player == 2" test "$(delta "$SCRATCH/s1" "$SCRATCH/s2" sent_challenge_player)" -eq 2
check "pass_through == 0 (cache hid everything)" test "$(delta "$SCRATCH/s1" "$SCRATCH/s2" pass_through)" -eq 0
check "no drops" test "$(delta "$SCRATCH/s1" "$SCRATCH/s2" dropped_rate_ip)" -eq 0
check "backend A saw nothing (counter flat)" test "$(cnt "$SCRATCH/counter-a")" -eq "$CA"
check "backend B saw nothing (counter flat)" test "$(cnt "$SCRATCH/counter-b")" -eq "$CB"

# ---------------------------------------------------------------------------
echo
echo "== 4. stale entry -> pass-through"
sleep $((TTL + 1))
snap_stats "$SCRATCH/s3"
check_client "stale INFO A passed through and answered by backend" info \
	"$IP_H:$PORT_A" --expect-name FakeServerAlpha --players-count 2
snap_stats "$SCRATCH/s4"
check "2 request datagrams passed through" test "$(delta "$SCRATCH/s3" "$SCRATCH/s4" pass_through)" -eq 2
check "stale challenge drop counted" test "$(delta "$SCRATCH/s3" "$SCRATCH/s4" dropped_stale)" -eq 1
check "backend A served exactly one answer" test "$(cnt "$SCRATCH/counter-a")" -eq $((CA + 1))

# ---------------------------------------------------------------------------
echo
echo "== 5. backend A down -> B unaffected"
"$BIN" serve --config "$SCRATCH/daemon.toml" >"$SCRATCH/daemon2.log" 2>&1 &
DAEMON_PID=$!
wait_warm
kill "$FAKE_A_PID"
FAKE_A_PID=""
# Let the daemon fail A (entry goes stale) while B keeps refreshing.
sleep $((TTL + 1))
check "daemon logged A refresh failures" grep -q "10.200.1.1:$PORT_A] refresh failed" "$SCRATCH/daemon2.log"
check "daemon kept refreshing B" grep -q "10.200.1.1:$PORT_B] refreshed" "$SCRATCH/daemon2.log"
stop_daemon
sleep 0.3
CA=$(cnt "$SCRATCH/counter-a")
CB=$(cnt "$SCRATCH/counter-b")
snap_stats "$SCRATCH/s5"

check_client "INFO B still served after A died" info "$IP_H:$PORT_B" \
	--expect-name FakeServerBeta --players-count 30
check_client "PLAYER B still served (single datagram) after A died" players \
	"$IP_H:$PORT_B" --players-count 30 --name-prefix Beta --expect-single
check_client "INFO A now times out (backend dead, entry stale)" timeout "$IP_H:$PORT_A"
snap_stats "$SCRATCH/s6"
check "B fully cached (counter flat)" test "$(cnt "$SCRATCH/counter-b")" -eq "$CB"
check "A stays dead (counter flat)" test "$(cnt "$SCRATCH/counter-a")" -eq "$CA"
check "A query passed through (1 datagram)" test "$(delta "$SCRATCH/s5" "$SCRATCH/s6" pass_through)" -eq 1
check "B queries served from cache" test "$(delta "$SCRATCH/s5" "$SCRATCH/s6" served_info)" -eq 1
check "no B drops" test "$(delta "$SCRATCH/s5" "$SCRATCH/s6" dropped_stale)" -eq 0

# ---------------------------------------------------------------------------
echo
echo "== 6. rate-limit burst (unknown port, 5 tokens @ 5/s per source IP)"
snap_stats "$SCRATCH/s7"
ip netns exec "$NS" python3 "$SCRIPT_DIR/client.py" burst "$IP_H:27099" 25
sleep 0.5
snap_stats "$SCRATCH/s8"
DRIP=$(delta "$SCRATCH/s7" "$SCRATCH/s8" dropped_rate_ip)
PT=$(delta "$SCRATCH/s7" "$SCRATCH/s8" pass_through)
UK=$(delta "$SCRATCH/s7" "$SCRATCH/s8" unknown_key)
check "burst seen by classifier (unknown_key == 25)" test "$UK" -eq 25
check "burst dropped at rate limit (>= 15 drops)" test "$DRIP" -ge 15
check "burst limited pass-through (<= 10)" test "$PT" -le 10

# ---------------------------------------------------------------------------
echo
echo "== 7. per-instance TTL (A short, B long)"
# Scenario 5 killed fake A; scenario 6's burst drained the per-IP
# pass-through bucket. Restart A and give the config a roomy pass-through
# budget so this scenario measures cache-vs-staleness, not rate limiting.
python3 "$SCRIPT_DIR/fake_server.py" --bind "$IP_H" --port "$PORT_A" \
	--name FakeServerAlpha --players 2 --player-prefix Alpha \
	--counter "$SCRATCH/counter-a7" >"$SCRATCH/fake-a2.log" 2>&1 &
FAKE_A_PID=$!
sleep 0.3
kill -0 "$FAKE_A_PID" 2>/dev/null
cat >"$SCRATCH/daemon-ttl.toml" <<EOF
[bpf]
pin_dir = "$PINS"

[defaults]
ttl_secs = 30
interval_secs = 1
timeout_ms = 1000
# Big pass-through bucket: the stale-A dance below must not be blocked by
# scenario 6's leftover token drain (and scenario 8 probes inherit this).
per_ip_capacity = 100000
per_ip_refill_per_s = 5000

[[server]]
ip = "$IP_H"
port = $PORT_A
ttl_secs = 2

[[server]]
ip = "$IP_H"
port = $PORT_B
ttl_secs = 30
EOF
"$BIN" serve --config "$SCRATCH/daemon-ttl.toml" >"$SCRATCH/daemon-ttl.log" 2>&1 &
DAEMON_PID=$!
wait_warm 2 "$SCRATCH/daemon-ttl.log"
# wait_warm exits as soon as entries exist; A/B may still carry the old
# 30s TTL from the earlier scenarios, so wait for A's first refresh with
# the per-instance TTL actually landing in the entry.
for i in $(seq 1 40); do
	if "$BIN" status --pin-dir "$PINS" 2>/dev/null | grep -q ":$PORT_A  .*ttl=2s"; then
		break
	fi
	sleep 0.5
done
"$BIN" status --pin-dir "$PINS" >"$SCRATCH/status-ttl.txt"
check "A entry carries its per-instance TTL (2s)" \
	grep -q ":$PORT_A  .*ttl=2s" "$SCRATCH/status-ttl.txt"
check "B entry carries its per-instance TTL (30s)" \
	grep -q ":$PORT_B  .*ttl=30s" "$SCRATCH/status-ttl.txt"
stop_daemon
sleep 3
CA=$(cnt "$SCRATCH/counter-a7")
CB=$(cnt "$SCRATCH/counter-b")
snap_stats "$SCRATCH/s9"
check_client "stale A (ttl 2s) passed through to the backend" \
	info "$IP_H:$PORT_A" --expect-name FakeServerAlpha --players-count 2 --timeout 6
snap_stats "$SCRATCH/s10"
check "both stale-A request datagrams passed through" \
	test "$(delta "$SCRATCH/s9" "$SCRATCH/s10" pass_through)" -eq 2
check "A answered by the backend (counter +1)" \
	test "$(cnt "$SCRATCH/counter-a7")" -eq $((CA + 1))
check_client "fresh B (ttl 30s) still served from cache" \
	info "$IP_H:$PORT_B" --expect-name FakeServerBeta --players-count 30
snap_stats "$SCRATCH/s11"
check "B answered from cache (backend counter flat)" \
	test "$(cnt "$SCRATCH/counter-b")" -eq "$CB"
check "B never passed-through while fresh" \
	test "$(delta "$SCRATCH/s10" "$SCRATCH/s11" pass_through)" -eq 0
check "at least one B cache hit recorded" \
	test "$(delta "$SCRATCH/s9" "$SCRATCH/s11" served_info)" -ge 1

# ---------------------------------------------------------------------------
echo
echo "== 8. scale: 8 instances cached, isolated, and served from cache"
sleep 1
SCALE_PORTS=()
for port in 27220 27221 27222 27223 27224 27225 27226 27227 \
	27061 27062 27063 27064 27065 27066 27067 27068; do
	[ "${#SCALE_PORTS[@]}" -lt 8 ] || break
	if probe_port "$port"; then SCALE_PORTS+=("$port"); fi
done
[ "${#SCALE_PORTS[@]}" -eq 8 ] || {
	echo "e2e: found only ${#SCALE_PORTS[@]} usable backend ports (need 8)" >&2
	exit 1
}
echo "e2e: scale backend ports ${SCALE_PORTS[*]}"
NAMES=(Alpha Bravo Charlie Delta Echo Foxtrot Golf Hotel)
SCALE_PIDS=""
SCALE_COUNTERS=()
for i in "${!SCALE_PORTS[@]}"; do
	port=${SCALE_PORTS[i]}
	counter="$SCRATCH/counter-s$i"
	python3 "$SCRIPT_DIR/fake_server.py" --bind "$IP_H" --port "$port" \
		--name "Scale${NAMES[i]}" --players $((3 + i)) \
		--player-prefix "S${NAMES[i]}" --counter "$counter" \
		>"$SCRATCH/fake-s$i.log" 2>&1 &
	SCALE_PIDS+="$! "
	SCALE_COUNTERS+=("$counter")
done
sleep 0.8
for pid in $SCALE_PIDS; do
	if ! kill -0 "$pid" 2>/dev/null; then
		echo "e2e: scale fake server failed to start"
		cat "$SCRATCH"/fake-s*.log
		exit 1
	fi
done
SCALE_PIDS="${SCALE_PIDS% }"

{
	echo '[bpf]'
	echo "pin_dir = \"$PINS\""
	echo '[defaults]'
	echo 'ttl_secs = 30'
	echo 'interval_secs = 2'
	echo 'timeout_ms = 1000'
	echo 'per_ip_capacity = 100000'
	echo 'per_ip_refill_per_s = 5000'
	for port in "${SCALE_PORTS[@]}"; do
		echo "[[server]]"
		echo "ip = \"$IP_H\""
		echo "port = $port"
	done
} >"$SCRATCH/daemon-scale.toml"
"$BIN" serve --config "$SCRATCH/daemon-scale.toml" >"$SCRATCH/daemon-scale.log" 2>&1 &
DAEMON_PID=$!
# 10 warmed entries: the 8 scale instances + the still-present A/B entries.
wait_warm 10 "$SCRATCH/daemon-scale.log"
# Stop the daemon before the client queries: the fakes' counters must not
# move while they are watched (scenarios 1-5 use the same pattern).
stop_daemon
sleep 0.3
SCA=()
for i in "${!SCALE_COUNTERS[@]}"; do
	SCA+=("$(cnt "${SCALE_COUNTERS[i]}")")
done

"$BIN" status --pin-dir "$PINS" >"$SCRATCH/status-scale.txt"
check "status summary shows instance count over the 4096 capacity" \
	grep -q "cache entries: 10 / 4096" "$SCRATCH/status-scale.txt"
check "status lists per-instance names" \
	grep -q "name=ScaleAlpha" "$SCRATCH/status-scale.txt"
check "status entry carries per-instance TTL" \
	grep -q "ttl=30s" "$SCRATCH/status-scale.txt"

for i in "${!SCALE_PORTS[@]}"; do
	port=${SCALE_PORTS[i]}
	check_client "scale:${port} served from cache as 'Scale${NAMES[i]}'" \
		info "$IP_H:$port" --expect-name "Scale${NAMES[i]}" \
		--players-count $((3 + i))
done

"$BIN" status --json --pin-dir "$PINS" >"$SCRATCH/status.json"
check "status --json reports all 8 instances with capacity/names" python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert d["capacity"] == 4096, d
assert len(d["entries"]) == d["count"] >= 10, d  # 8 scale + backends A/B
scale = {e["name"] for e in d["entries"] if e["name"].startswith("Scale")}
want = {"ScaleAlpha", "ScaleBravo", "ScaleCharlie", "ScaleDelta",
        "ScaleEcho", "ScaleFoxtrot", "ScaleGolf", "ScaleHotel"}
assert scale == want, scale
for e in d["entries"]:
	assert e["ip"].count(".") == 3, e
	assert e["info_len"] > 0 and e["info_age_s"] is not None, e
	assert e["ttl_s"] > 0, e
' "$SCRATCH/status.json"

snap_stats "$SCRATCH/s12"
for i in "${!SCALE_PORTS[@]}"; do
	port=${SCALE_PORTS[i]}
	check_client "scale:${port} repeat INFO still served from cache" \
		info "$IP_H:$port" --expect-name "Scale${NAMES[i]}" --players-count $((3 + i))
done
snap_stats "$SCRATCH/s13"
check "8 repeat cache hits, zero pass-through" \
	test "$(delta "$SCRATCH/s12" "$SCRATCH/s13" pass_through)" -eq 0
check "8 repeat cache hits counted" \
	test "$(delta "$SCRATCH/s12" "$SCRATCH/s13" served_info)" -eq 8
for i in "${!SCALE_COUNTERS[@]}"; do
	check "scale backend ${SCALE_PORTS[i]} saw nothing (counter flat)" \
		test "$(cnt "${SCALE_COUNTERS[i]}")" -eq "${SCA[i]}"
done
stop_daemon

# ---------------------------------------------------------------------------
echo
echo "== 9. prometheus /metrics endpoint"
# The daemon hosts /metrics on loopback (same-host scrape: no firewall in
# the way). Probe a few candidates so a busy box does not trip the scenario.
METRIC_PORT=""
for p in 19102 19103 19104; do
	if python3 -c '
import socket
s = socket.socket()
s.bind(("127.0.0.1", '"$p"'))
s.close()
'; then
		METRIC_PORT=$p
		break
	fi
done
[ -n "$METRIC_PORT" ] || {
	echo "e2e: no free loopback port for the metrics endpoint" >&2
	exit 1
}
echo "e2e: metrics on 127.0.0.1:$METRIC_PORT"

{
	echo '[bpf]'
	echo "pin_dir = \"$PINS\""
	echo '[defaults]'
	echo 'ttl_secs = 30'
	echo 'interval_secs = 2'
	echo 'timeout_ms = 1000'
	echo '[metrics]'
	echo "listen = \"127.0.0.1:$METRIC_PORT\""
	for port in "${SCALE_PORTS[@]}"; do
		echo "[[server]]"
		echo "ip = \"$IP_H\""
		echo "port = $port"
	done
} >"$SCRATCH/daemon-metrics.toml"
"$BIN" serve --config "$SCRATCH/daemon-metrics.toml" >"$SCRATCH/daemon-metrics.log" 2>&1 &
DAEMON_PID=$!
wait_warm 8 "$SCRATCH/daemon-metrics.log"

scrape() {
	python3 -c '
import sys, urllib.request
with open(sys.argv[1], "wb") as f:
    f.write(urllib.request.urlopen(
        "http://127.0.0.1:" + sys.argv[2] + "/metrics", timeout=5).read())
' "$1" "$METRIC_PORT"
}
# Extract the value of a metric line (exact match on the whole metric
# token, so # HELP/# TYPE lines for the same name never match).
metric() {
	awk -v m="$1" '$1 == m {print $2; exit}' "$2" 2>/dev/null
}

# Wait for the endpoint (it starts with the daemon, before the entries).
for i in $(seq 1 30); do
	if scrape "$SCRATCH/m0"; then
		break
	fi
	sleep 0.5
done
check "metrics: endpoint came up" test -s "$SCRATCH/m0"
scrape "$SCRATCH/m1"

check "metrics: BPF event family with HELP/TYPE headers" \
	grep -q "# TYPE a2scache_bpf_events_total counter" "$SCRATCH/m1"
check "metrics: all 18 BPF event series present" \
	test "$(grep -c '^a2scache_bpf_events_total{' "$SCRATCH/m1")" -eq 18
check "metrics: cache capacity is the compile-time 4096" \
	test "$(metric 'a2scache_cache_capacity' "$SCRATCH/m1")" = "4096"
check "metrics: the 8 scale instances are cached (>= 8 entries)" \
	test "$(metric 'a2scache_cache_entries' "$SCRATCH/m1")" -ge 8
check "metrics: bpf_attached reports the readable maps" \
	test "$(metric 'a2scache_bpf_attached' "$SCRATCH/m1")" -eq 1
check "metrics: warmed backend reports up" \
	grep -q "a2scache_backend_up{ip=\"$IP_H\",port=\"${SCALE_PORTS[0]}\"} 1" \
	"$SCRATCH/m1"
check "metrics: per-entry gauges present for a warmed instance" \
	grep -q "a2scache_entry_info_age_seconds{ip=\"$IP_H\",port=\"${SCALE_PORTS[0]}\"}" \
	"$SCRATCH/m1"
check "metrics: build info carries the version" \
	grep -q 'a2scache_build_info{version="[0-9.]*"} 1' "$SCRATCH/m1"

S1=$(metric 'a2scache_bpf_events_total{stat="served_info"}' "$SCRATCH/m1")
check_client "metrics: INFO query served from cache" \
	info "$IP_H:${SCALE_PORTS[0]}" --expect-name "Scale${NAMES[0]}"
scrape "$SCRATCH/m2"
S2=$(metric 'a2scache_bpf_events_total{stat="served_info"}' "$SCRATCH/m2")
check "metrics: served_info counter advanced by exactly one cache hit" \
	test "$S2" -eq $((S1 + 1))
stop_daemon

# ---------------------------------------------------------------------------
echo
echo "== 10. plugin control event triggers an immediate cache refresh"
# One scale fake server is still alive from scenario 8. Configure a daemon
# with a 60s interval so *only* a plugin event can cause a refresh during
# this scenario, and keep metrics on to check the new families.
free_port() {
	python3 -c '
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
'
}
CONTROL_PORT=$(free_port)
C10_METRIC_PORT=$(free_port)
CTRL_PORT=${SCALE_PORTS[0]}

{
	echo '[bpf]'
	echo "pin_dir = \"$PINS\""
	echo '[control]'
	echo "listen = \"127.0.0.1:$CONTROL_PORT\""
	echo '[metrics]'
	echo "listen = \"127.0.0.1:$C10_METRIC_PORT\""
	echo '[defaults]'
	echo 'ttl_secs = 30'
	echo 'interval_secs = 60'
	echo 'timeout_ms = 1000'
	echo '[[server]]'
	echo "ip = \"$IP_H\""
	echo "port = $CTRL_PORT"
} >"$SCRATCH/daemon-control.toml"
"$BIN" serve --config "$SCRATCH/daemon-control.toml" >"$SCRATCH/daemon-control.log" 2>&1 &
DAEMON_PID=$!
wait_warm 1 "$SCRATCH/daemon-control.log"

for i in $(seq 1 40); do
	grep -q 'control: listening' "$SCRATCH/daemon-control.log" && break
	sleep 0.2
done
check "control: endpoint listening on loopback" \
	grep -q 'control: listening' "$SCRATCH/daemon-control.log"

post_event() {
	python3 -c '
import sys, urllib.request, urllib.parse, urllib.error
data = urllib.parse.urlencode({"port": sys.argv[2], "reason": sys.argv[3]}).encode()
try:
    r = urllib.request.urlopen("http://127.0.0.1:" + sys.argv[1] + "/event", data=data, timeout=3)
    print(r.status)
except urllib.error.HTTPError as e:
    print(e.code)
' "$1" "$2" "$3"
}

C10_CNT=$(cnt "${SCALE_COUNTERS[0]}")
snap_stats "$SCRATCH/c10-s1"

post_event "$CONTROL_PORT" "$CTRL_PORT" join >"$SCRATCH/c10-post"
check "control: plugin join event accepted (HTTP 200)" \
	grep -q '^200$' "$SCRATCH/c10-post"

for i in $(seq 1 50); do
	grep -q '(via plugin)' "$SCRATCH/daemon-control.log" && break
	sleep 0.2
done
check "control: refresh actually ran via the plugin trigger" \
	grep -q '(via plugin)' "$SCRATCH/daemon-control.log"
check "control: backend refetched once (INFO + PLAYER, counter +2)" \
	test "$(cnt "${SCALE_COUNTERS[0]}")" -eq $((C10_CNT + 2))

# The refreshed entry must still be served entirely in BPF.
snap_stats "$SCRATCH/c10-s2"
check_client "control: cache hit after the plugin-triggered refresh" \
	info "$IP_H:$CTRL_PORT" --expect-name "Scale${NAMES[0]}" \
	--players-count $((3))
snap_stats "$SCRATCH/c10-s3"
check "control: no pass-through during the cached query" \
	test "$(delta "$SCRATCH/c10-s2" "$SCRATCH/c10-s3" pass_through)" -eq 0
check "control: served_info advanced by exactly one" \
	test "$(delta "$SCRATCH/c10-s2" "$SCRATCH/c10-s3" served_info)" -eq 1

# Unknown ports are rejected; a map-change event triggers a second refresh.
post_event "$CONTROL_PORT" 65534 join >"$SCRATCH/c10-bad"
check "control: unknown game port rejected (HTTP 400)" \
	grep -q '^400$' "$SCRATCH/c10-bad"

C10_CNT2=$(cnt "${SCALE_COUNTERS[0]}")
post_event "$CONTROL_PORT" "$CTRL_PORT" map >"$SCRATCH/c10-post2"
check "control: map-change event accepted (HTTP 200)" \
	grep -q '^200$' "$SCRATCH/c10-post2"
for i in $(seq 1 50); do
	[ "$(cnt "${SCALE_COUNTERS[0]}")" -ge $((C10_CNT2 + 2)) ] && break
	sleep 0.2
done
check "control: map change triggered a second refetch" \
	test "$(cnt "${SCALE_COUNTERS[0]}")" -eq $((C10_CNT2 + 2))

# Metrics expose the endpoint state and how the refreshes were triggered.
scrape10() {
	python3 -c '
import sys, urllib.request
with open(sys.argv[1], "wb") as f:
    f.write(urllib.request.urlopen(
        "http://127.0.0.1:" + sys.argv[2] + "/metrics", timeout=5).read())
' "$1" "$C10_METRIC_PORT"
}
for i in $(seq 1 30); do
	if scrape10 "$SCRATCH/c10-m"; then break; fi
	sleep 0.2
done
check "control: metrics endpoint up" test -s "$SCRATCH/c10-m"
check "control: a2scache_control_up == 1" \
	test "$(metric 'a2scache_control_up' "$SCRATCH/c10-m")" -eq 1
check "control: plugin refresh trigger counted" \
	test "$(metric "a2scache_refresh_triggers_total{ip=\"$IP_H\",port=\"$CTRL_PORT\",reason=\"plugin\"}" "$SCRATCH/c10-m")" -ge 2
stop_daemon

# ---------------------------------------------------------------------------
echo
echo "e2e: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
