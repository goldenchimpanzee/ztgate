#!/usr/bin/env bash
# 세션 키를 바꾸는 동안 터널이 패킷을 잃는지 잰다 (docs/decisions/0015-overlapping-rekey.md).
#
#   tools/loadgen/rekey.sh [out-dir]        root 가 아니면 사용자 네임스페이스 안에서 돈다
#   sudo tools/loadgen/rekey.sh [out-dir]   root 면 새 네트워크 네임스페이스 안에서 돈다
#
# iperf.sh 와 같은 두 네임스페이스에 실제 vpn_server 와 vpn_client 를 띄운다. 서버의 키 수명을
# LIFETIME 초(-L)로 줄이고, 클라이언트 쪽에서 서버의 터널 주소로 ping 을 RATE 개/초로 DUR 초 동안
# 보낸다. 그 사이 키를 DUR / LIFETIME 번쯤 바꾼다. 키를 바꿀 때 세션이 끊기면(v9) 그때마다 다시
# 핸드셰이크하는 동안의 ping 이 사라지고, 끊기지 않으면(v10) 잃는 것이 없어야 한다.
#
#   [서버 ns] vpn_server -L 5   192.0.2.1 --veth-- 192.0.2.2   vpn_client, ping 10.0.0.1 [클라이언트 ns]
#             tun 10.0.0.1                                    ztgate0 10.0.0.2
#
# 환경 변수
#   DUR=30        ping 을 보내는 시간(초)
#   RATE=100      초당 ping 수
#   LIFETIME=5    서버의 세션 키 수명(초, vpn_server -L)

set -u

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SERVER="$ROOT/server/bin/vpn_server"
CLIENT="$ROOT/client/bin/vpn_client"
OUT=${1:-$ROOT/tools/loadgen/out}
DUR=${DUR:-30}
RATE=${RATE:-100}
LIFETIME=${LIFETIME:-5}

PORT=9000
SRV_VETH=192.0.2.1
CLI_VETH=192.0.2.2
SRV_TUN=10.0.0.1
CLI_TUN=10.0.0.2
CLI_IF=ztgate0

# 측정 전용 기기. 키를 공개해도 된다.
DEV_ID=c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2
DEV_KEY=6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b

die() { echo "rekey: $*" >&2; exit 1; }

if [ -z "${ZTGATE_REKEY_NS:-}" ]; then
	[ -x "$SERVER" ] && [ -x "$CLIENT" ] || die "build first: make server client"
	mkdir -p "$OUT"
	OUT=$(cd "$OUT" && pwd)
	export ZTGATE_REKEY_NS=1
	if [ "$(id -u)" -eq 0 ]; then
		exec unshare -n "$0" "$OUT"
	fi
	exec unshare -rn "$0" "$OUT"
fi

WORK=$(mktemp -d)
SRV_PID=
CLI_PID=
NS_PID=

cleanup() {
	for p in $CLI_PID $SRV_PID $NS_PID; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	rm -rf "$WORK"
}
trap cleanup EXIT

in_cli() { nsenter -t "$NS_PID" -n --preserve-credentials "$@"; }

wait_for() {	# wait_for <초> <조건 명령...>
	local i=$(( $1 * 10 )); shift
	while [ "$i" -gt 0 ]; do
		"$@" >/dev/null 2>&1 && return 0
		sleep 0.1
		i=$((i - 1))
	done
	return 1
}

# ---- 네트워크 -----------------------------------------------------------------
ip link set lo up
unshare -n sleep infinity &
NS_PID=$!
sleep 0.2
ip link add v-srv type veth peer name v-cli
ip link set v-cli netns "$NS_PID"
ip addr add "$SRV_VETH/24" dev v-srv
ip link set v-srv up
in_cli ip link set lo up
in_cli ip addr add "$CLI_VETH/24" dev v-cli
in_cli ip link set v-cli up

# ---- 서버와 클라이언트 --------------------------------------------------------
echo "$DEV_ID $DEV_KEY $CLI_TUN" > "$WORK/devices.conf"
cat > "$WORK/acl.conf" <<EOF
10.0.0.0/24  $SRV_TUN/32  icmp  any  allow
any          any          any   any  deny
EOF
printf '%s %s\n' "$DEV_ID" "$DEV_KEY" > "$WORK/device"
chmod 600 "$WORK/devices.conf" "$WORK/acl.conf" "$WORK/device"

before=$(ip -o link show type tun | awk -F': ' '{print $2}')
# 로그로 키 교체를 센다. 파일로 보내면 stdout 이 블록 단위로 쌓여 끝날 때까지 비어 있다.
stdbuf -oL "$SERVER" -L "$LIFETIME" "$PORT" "$WORK/devices.conf" "$WORK/acl.conf" > "$WORK/server.log" 2>&1 &
SRV_PID=$!
wait_for 5 sh -c "ip -o link show type tun | grep -q ." || { cat "$WORK/server.log"; die "server did not start"; }
SRV_IF=$(ip -o link show type tun | awk -F': ' '{print $2}' | grep -vxF "$before" | head -n 1)
ip addr add "$SRV_TUN/24" dev "$SRV_IF"
ip link set "$SRV_IF" mtu 1400 up

nsenter -t "$NS_PID" -n --preserve-credentials "$CLIENT" -k "$WORK/device" \
	-i "$CLI_IF" run "$SRV_VETH" "$PORT" > "$WORK/client.log" 2>&1 &
CLI_PID=$!
wait_for 10 grep -qF "] connected" "$WORK/client.log" \
	|| { cat "$WORK/server.log" "$WORK/client.log"; die "client did not connect"; }

# ---- 측정 ---------------------------------------------------------------------
# -W 1: 1초 안에 오지 않은 답은 잃은 것으로 친다. 키를 바꾸는 순간에 늦게 온 답도 손실로 센다.
count=$((DUR * RATE))
interval=$(awk -v r="$RATE" 'BEGIN { printf "%.4f", 1 / r }')
in_cli ping -q -n -i "$interval" -W 1 -c "$count" "$SRV_TUN" > "$WORK/ping.log" 2>&1
sent=$(sed -n 's/^\([0-9]*\) packets transmitted.*/\1/p' "$WORK/ping.log")
got=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' "$WORK/ping.log")
[ -n "$sent" ] && [ -n "$got" ] || { cat "$WORK/ping.log"; die "ping did not report"; }

rekeys=$(grep -c "re-keyed as" "$WORK/server.log")
closed=$(grep -c "reached the key lifetime, asked to re-handshake" "$WORK/server.log")

TABLE="$OUT/rekey.md"
{
	echo "| 키 수명 | 보낸 시간 | 키 교체 (끊지 않음) | 끊고 다시 연 것 | 보낸 ping | 받은 ping | 잃은 ping |"
	echo "|---:|---:|---:|---:|---:|---:|---:|"
	printf '| %ss | %ss | %s | %s | %s | %s | %s |\n' "$LIFETIME" "$DUR" "$rekeys" "$closed" "$sent" "$got" "$((sent - got))"
	echo
	echo "- ping ${RATE}/s from the client namespace to the server's tunnel address, 1s timeout per reply"
	echo "- veth between two network namespaces, one session, kernel $(uname -r)"
} > "$TABLE"
cat "$TABLE"

# 키를 한 번도 바꾸지 않았으면 이 측정은 아무것도 말하지 않는다.
[ "$rekeys" -gt 0 ] || die "the session was never re-keyed in place"
