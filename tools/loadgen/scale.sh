#!/usr/bin/env bash
# 표의 크기(-S 세션, -D 기기, -R ACL 줄)를 키웠을 때 서버가 어떻게 되는지 잰다.
#
#   sudo tools/loadgen/scale.sh [out-dir]
#
# 행마다 서버를 새로 띄우고 다음을 잰다.
#
#   뜨는 시간   실행부터 "listening on UDP" 까지. 표를 잡고 기기 목록과 ACL 을 읽는 시간이다.
#               다시 읽기(SIGHUP)도 같은 파일을 같은 함수로 읽는다. 그쪽은 서버가 1초마다 도는
#               tick 에서 하므로 신호부터 재면 그 기다림이 섞여 따로 재지 않는다.
#   RSS         뜬 직후의 메모리.
#   받은 pps    부하 생성기(loadgen) 세션 하나가 56B 를 최대 속도로 DUR 초 보낸 왕복 처리량.
#
# ACL 은 부하 생성기의 패킷과 맞지 않는 deny 줄을 앞에 채우고 맞는 allow 를 맨 끝에 둔다. 패킷마다
# 위에서부터 훑으므로 줄 수가 늘면 처리량이 줄어드는 가장 나쁜 경우다. 기기 목록은 부하 생성기의
# 기기 하나에 공유 키 기기를 채운다. 세션과 기기는 해시 색인으로 찾으므로 크기와 상관없어야 한다.
#
# 환경 변수
#   DUR=5          한 행에서 보내는 시간(초)
#   ROWS           "세션 기기 줄" 을 쉼표로. 기본은 아래 ROWS_DEFAULT
#   PORT=19300
#
# TUN 을 만들고 10.0.0.1/12 를 붙이므로 root 로 돌린다. CPU 가 3개 이상이면 서버를 CPU 0 에,
# 부하 생성기를 CPU 1-2 에 묶는다 (bench.sh 와 같다).

set -u

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SERVER="$ROOT/server/bin/vpn_server"
LOADGEN="$ROOT/tools/loadgen/bin/loadgen"
OUT=${1:-$ROOT/tools/loadgen/out}
DUR=${DUR:-5}
PORT=${PORT:-19300}
ROWS_DEFAULT="4096 1 1,4096 4096 1,65536 65536 1,4096 1 1024,4096 1 16384,4096 1 65536"
ROWS=${ROWS:-$ROWS_DEFAULT}

# 부하 생성기 전용 기기. 측정용이라 키를 공개해도 된다.
DEV_ID=b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1
DEV_KEY=a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6
TUN_IP=10.0.0.9

die() { echo "scale: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (tun device + address)"
[ -x "$SERVER" ] && [ -x "$LOADGEN" ] || die "build first: make server tools"
command -v python3 >/dev/null || die "python3 not found"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

if [ "$(nproc)" -ge 3 ]; then
	PIN_SERVER=(taskset -c 0)
	PIN_LOADGEN=(taskset -c 1,2)
else
	PIN_SERVER=()
	PIN_LOADGEN=()
	echo "scale: only $(nproc) CPU(s) — server and loadgen share CPUs" >&2
fi

WORK=$(mktemp -d)
SRV_PID=
cleanup() {
	[ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null && wait "$SRV_PID" 2>/dev/null
	rm -rf "$WORK"
}
trap cleanup EXIT

wait_for() {	# wait_for <초> <조건 명령...>
	local i=$(( $1 * 100 )); shift
	while [ "$i" -gt 0 ]; do
		"$@" >/dev/null 2>&1 && return 0
		sleep 0.01
		i=$((i - 1))
	done
	return 1
}

# 기기 목록: 부하 생성기의 기기 + (n - 1) 대. ID 는 등록이 만드는 것처럼 무작위다 (색인이 ID 의 앞
# 4바이트로 버킷을 고르므로, 앞이 같은 ID 를 이어 붙이면 한 버킷에 몰린다). 터널 주소는 10.1.0.0 부터
# (서버의 대역은 /12).
write_devices() {
	python3 - "$1" "$2" "$DEV_ID $DEV_KEY $TUN_IP" <<'EOF'
import os, sys
path, n, first = sys.argv[1], int(sys.argv[2]), sys.argv[3]
with open(path, "w") as f:
    f.write(first + "\n")
    for i in range(n - 1):
        f.write("%s %s 10.%d.%d.%d\n" % (os.urandom(16).hex(), os.urandom(32).hex(),
                                         1 + (i >> 16), (i >> 8) & 255, i & 255))
EOF
	chmod 600 "$1"
}

# ACL: 맞지 않는 deny (n - 1) 줄 + 맨 끝에 부하 생성기의 ICMP 를 여는 allow.
write_acl() {
	python3 - "$1" "$2" "$TUN_IP" <<'EOF'
import sys
path, n, src = sys.argv[1], int(sys.argv[2]), sys.argv[3]
with open(path, "w") as f:
    for i in range(n - 1):
        f.write("10.%d.%d.%d/32 10.0.0.1/32 tcp %d deny\n" % (2 + (i >> 16), (i >> 8) & 255, i & 255, 1 + i % 65535))
    f.write("%s/32 10.0.0.1/32 icmp any allow\n" % src)
EOF
	chmod 600 "$1"
}

ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }

TABLE="$OUT/scale.md"
{
	echo "| 세션 표 (-S) | 기기 (-D, 목록) | ACL 줄 (-R, 파일) | 뜨는 시간 | RSS | 받은 pps (56B) | p99 |"
	echo "|---:|---:|---:|---:|---:|---:|---:|"
} > "$TABLE"
: > "$OUT/scale-loadgen.log"

IFS=, read -r -a rows <<< "$ROWS"
for row in "${rows[@]}"; do
	read -r sessions devices rules <<< "$row"
	write_devices "$WORK/devices.conf" "$devices"
	write_acl "$WORK/acl.conf" "$rules"
	log="$WORK/server.log"

	before=$(ip -o link show type tun | awk -F': ' '{print $2}')
	t0=$(date +%s%N)
	"${PIN_SERVER[@]}" stdbuf -oL "$SERVER" -n 12 -S "$sessions" -D "$devices" -R "$rules" \
		"$PORT" "$WORK/devices.conf" "$WORK/acl.conf" > "$log" 2>&1 &
	SRV_PID=$!
	wait_for 60 grep -q "^listening on UDP" "$log" || { cat "$log"; die "server did not start ($row)"; }
	start_ms=$(ms_since "$t0")
	rss=$(awk '/^VmRSS/ { printf "%.0f MB", $2 / 1024 }' "/proc/$SRV_PID/status")

	dev=$(ip -o link show type tun | awk -F': ' '{print $2}' | grep -vxF "$before" | head -n 1)
	[ -n "$dev" ] || die "server did not create a tun device"
	ip addr add 10.0.0.1/12 dev "$dev"
	ip link set "$dev" mtu 1400 up

	line=$("${PIN_LOADGEN[@]}" "$LOADGEN" -s 56 -t "$DUR" 127.0.0.1 "$PORT" "$DEV_ID" "$DEV_KEY" \
		| tee -a "$OUT/scale-loadgen.log" | grep '^RESULT') || { cat "$log"; die "loadgen failed ($row)"; }
	for kv in ${line#RESULT }; do
		printf -v "R_${kv%%=*}" '%s' "${kv#*=}"
	done

	printf '| %s | %s | %s | %s ms | %s | %s | %s us |\n' "$sessions" "$devices" "$rules" \
		"$start_ms" "$rss" "$R_rx_pps" "$R_p99_us" >> "$TABLE"

	kill "$SRV_PID" 2>/dev/null
	wait "$SRV_PID" 2>/dev/null
	SRV_PID=
done

{
	echo
	echo "- CPU: $(lscpu | sed -n 's/^Model name: *//p'), $(nproc) cores, kernel $(uname -r)"
	echo "- ${DUR}s per row, loopback, one loadgen session, inner ICMP echo to 10.0.0.1; the matching ACL rule is the last line"
	echo "- devices are shared-key devices with random IDs; start = exec until 'listening on UDP'"
	if [ ${#PIN_SERVER[@]} -gt 0 ]; then
		echo "- server pinned to CPU 0, loadgen to CPU 1-2"
	else
		echo "- not pinned"
	fi
} >> "$TABLE"

cat "$TABLE"
