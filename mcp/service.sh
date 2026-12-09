#!/usr/bin/env bash
# ztgate.service 가 부른다. PORT / TUN_IP / PREFIX / MTU 는 유닛의 EnvironmentFile
# (/etc/ztgate/server.env) 에서 온다.
#
#   service.sh run            vpn_server 로 exec (ExecStart)
#   service.sh tun-up <pid>   서버가 만든 tun 에 주소를 붙이고 올린다 (ExecStartPost)
#   service.sh forward-down   터널 밖으로의 전달 규칙을 뺀다 (ExecStopPost)
#
# server.env 에 FORWARD_OUT=<인터페이스> 가 있으면 tun-up 이 그 인터페이스로의 전달을 켠다.
# SESSION_LIFETIME=<초> 가 있으면 세션 키를 그 주기로 바꾼다 (vpn_server -L, 기본 3600).
# MAX_SESSIONS=<수> 가 있으면 동시 세션을 그만큼 받는다 (vpn_server -S, 기본 4096, 많아야 65536).
# MAX_DEVICES=<수> 가 있으면 기기 목록에 그만큼 둘 수 있다 (vpn_server -D, 기본 4096).
# MAX_RULES=<수> 가 있으면 ACL 에 그만큼 둘 수 있다 (vpn_server -R, 기본 1024).
# TUN6_PREFIX=fdXX:XXXX:XXXX::/64 가 있으면 터널 안 IPv6 를 나른다 (vpn_server -6, ADR 0018). tun-up 이
# 서버의 IPv6 터널 주소(그 대역 + TUN_IP)를 붙이고, FORWARD_OUT 이 있으면 IPv6 도 내보낸다.

set -eu

ETC=/etc/ztgate
SERVER=/opt/ztgate/server/bin/vpn_server

# 터널로 들어온 패킷을 이 장비 뒤의 네트워크로 내보낸다 (FORWARD_OUT=<나가는 인터페이스>).
#
# vpn_server 는 패킷을 tun 에 쓰는 데까지만 한다. 그 뒤 어디로 보낼지는 커널의 일이라
# 여기서 켠다. 누가 어디로 갈 수 있는지는 여전히 vpn_server 의 ACL 이 정한다 — 규칙에
# 없는 목적지는 tun 에 쓰이지도 않는다. 아래 규칙은 그 뒤의 길을 터 주는 것과, 반대
# 방향을 막는 것이다.
#
#   주소 변환  터널 주소(10.0.0.x)는 이 장비만 아는 주소다. 그대로 내보내면 받은 쪽이
#             답을 돌려보낼 길이 없다. 나갈 때 이 장비의 주소로 바꾼다.
#   반대 방향  바깥에서 터널 쪽으로는 안에서 시작한 연결의 답만 들인다. 기기가 사내
#             자원에 닿게 하려는 것이지, 사내에서 기기로 들어오게 하려는 것이 아니다.
#   그 밖      터널에서 들어와 다른 인터페이스로 나가는 것은 막는다. FORWARD_OUT 하나만
#             연다.
#
# 규칙은 우리 표(table ip ztgate) 하나에 모은다. 장비에 이미 있는 방화벽 규칙을 고치지
# 않고, 지울 때도 그 표만 지우면 된다. firewalld 같은 다른 방화벽이 전달을 막고 있으면
# 그쪽에서도 열어야 한다 (README).
forward_up() {
	local dev=$1 net

	ip link show "$FORWARD_OUT" > /dev/null 2>&1 ||
		{ echo "FORWARD_OUT=$FORWARD_OUT: no such interface" >&2; exit 1; }

	# 터널 대역은 방금 붙인 주소에서 커널이 만든 경로로 읽는다. TUN_IP 와 PREFIX 로 다시
	# 계산하면 같은 값을 두 군데서 따로 구하게 된다.
	net=$(ip -4 -o route show dev "$dev" proto kernel | awk '{ print $1; exit }')
	[ -n "$net" ] || { echo "no tunnel subnet on $dev" >&2; exit 1; }

	sysctl -qw net.ipv4.ip_forward=1

	# 표를 선언한 뒤 지우고 다시 만든다. 한 번에 적용되므로 규칙이 반쯤 들어간 순간이 없고,
	# 이전 실행이 남긴 표가 있어도 겹치지 않는다.
	nft -f - <<EOF
table ip ztgate
delete table ip ztgate
table ip ztgate {
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "$dev" oifname "$dev" accept
		iifname "$dev" oifname "$FORWARD_OUT" accept
		iifname "$FORWARD_OUT" oifname "$dev" ct state established,related accept
		iifname "$dev" drop
		oifname "$dev" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr $net oifname "$FORWARD_OUT" masquerade
	}
}
EOF
	echo "forward: $net -> $FORWARD_OUT (masquerade), replies only on the way back"
}

# IPv6 판 (TUN6_PREFIX 가 있을 때). 규칙은 IPv4 와 같고, 내보낼 때 NAT66(masquerade)으로 이 장비의
# 주소로 바꾼다 — ULA 대역의 경로를 바깥 라우터에 더하지 않아도 되게 한다 (ADR 0018).
#
# 전달을 켜면 커널은 그 인터페이스의 라우터 광고(RA)를 더 받지 않는다 (accept_ra=1 일 때). 이 장비의
# IPv6 주소를 SLAAC 로 받는 곳에서는 주소가 사라질 수 있어, FORWARD_OUT 의 accept_ra 가 1 이면 2 로
# 올려 전달 중에도 받게 한다.
forward6_up() {
	local dev=$1 ra=/proc/sys/net/ipv6/conf/$FORWARD_OUT/accept_ra

	if [ -r "$ra" ] && [ "$(cat "$ra")" = 1 ]; then
		sysctl -qw "net.ipv6.conf.$FORWARD_OUT.accept_ra=2"
	fi
	sysctl -qw net.ipv6.conf.all.forwarding=1

	nft -f - <<EOF
table ip6 ztgate6
delete table ip6 ztgate6
table ip6 ztgate6 {
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "$dev" oifname "$dev" accept
		iifname "$dev" oifname "$FORWARD_OUT" accept
		iifname "$FORWARD_OUT" oifname "$dev" ct state established,related accept
		iifname "$dev" drop
		oifname "$dev" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip6 saddr $TUN6_PREFIX oifname "$FORWARD_OUT" masquerade
	}
}
EOF
	echo "forward: $TUN6_PREFIX -> $FORWARD_OUT (masquerade), replies only on the way back"
}

# 서버의 IPv6 터널 주소: 대역(…::/64)의 끝에 TUN_IP 의 32비트를 붙인다. 10.0.0.1 이면 …::a00:1.
tun6_addr() {
	local a b c d

	case "$TUN6_PREFIX" in
	*::/64) ;;
	*) echo "TUN6_PREFIX=$TUN6_PREFIX: write it as a ULA /64 ending in ::/64 (fd12:3456:789a::/64)" >&2; exit 1 ;;
	esac
	IFS=. read -r a b c d <<EOF
$TUN_IP
EOF
	printf '%s%x:%x\n' "${TUN6_PREFIX%/64}" $((a * 256 + b)) $((c * 256 + d))
}

case "${1:-}" in
run)
	# 상태 소켓은 RuntimeDirectory(/run/ztgate, ztgate 소유 700) 안에 둔다. ztgate_ctl 이 읽는다.
	# -n / -m 은 아래 tun-up 이 tun 에 붙이는 값과 같아야 한다. 서버가 그대로 클라이언트에
	# 내려 준다.
	# -e: 등록 코드의 대기 목록. 서버가 그 코드로 온 기기를 devices.conf 에 직접 올린다.
	# -k: 서버 키. 등록 코드로 올라오는 기기(공개키 기기)의 키를 그것으로 뽑는다. install.sh 가 만든다.
	args=(-s /run/ztgate/status.sock -a /var/log/ztgate/audit.log -e "$ETC/enroll.conf" -k "$ETC/server.key" -n "$PREFIX" -m "$MTU")

	# TCP_PORT=443: UDP 가 막힌 곳의 클라이언트를 TCP 로도 받는다 (-t). 그 포트를 방화벽에서 연다.
	if [ -n "${TCP_PORT:-}" ]; then
		args+=(-t "$TCP_PORT")
	fi
	# AUTH_RATE=N: 한 주소에서 받는 AUTH 를 초당 N 개로 (-r). 기본 20, 0 이면 끈다.
	if [ -n "${AUTH_RATE:-}" ]; then
		args+=(-r "$AUTH_RATE")
	fi
	# WORKERS=N: 워커 N 개 (-w). 기본 1.
	if [ -n "${WORKERS:-}" ]; then
		args+=(-w "$WORKERS")
	fi

	# STATEFUL=1: 클라이언트로 가는 패킷은 그 클라이언트가 연 흐름의 답만 들인다 (-F).
	if [ "${STATEFUL:-0}" = 1 ]; then
		args+=(-F)
	fi

	# 세션 키의 수명. 적지 않으면 서버의 기본값(1시간)이다.
	if [ -n "${SESSION_LIFETIME:-}" ]; then
		args+=(-L "$SESSION_LIFETIME")
	fi

	# 세션 표의 크기. 적지 않으면 서버의 기본값(4096)이다.
	if [ -n "${MAX_SESSIONS:-}" ]; then
		args+=(-S "$MAX_SESSIONS")
	fi
	if [ -n "${MAX_DEVICES:-}" ]; then
		args+=(-D "$MAX_DEVICES")
	fi
	if [ -n "${MAX_RULES:-}" ]; then
		args+=(-R "$MAX_RULES")
	fi

	# 터널 안 IPv6. 아래 tun-up 이 같은 대역의 주소를 tun 에 붙인다.
	if [ -n "${TUN6_PREFIX:-}" ]; then
		args+=(-6 "$TUN6_PREFIX")
	fi

	# 내부 DNS 는 dns.conf 가 있을 때만 내려 준다 (README 의 "내부 DNS").
	if [ -f "$ETC/dns.conf" ]; then
		args+=(-d "$ETC/dns.conf")
	fi

	# 사용자 로그인은 IdP 설정이 있을 때만 받는다 (README 의 "사용자 로그인").
	if [ -f "$ETC/idp.conf" ]; then
		args+=(-u "$ETC/idp.conf")
	fi
	args+=("$PORT" "$ETC/devices.conf")

	# ACL 은 파일이 있으면 켜진 것이다. 켜고 끄는 것은 시작할 때만 정해지므로, 어떤
	# 내용으로 떴는지 적어 둔다 — ztgate_ctl 이 지금 파일과 비교해 재시작이 필요한지 안다.
	if [ -f "$ETC/acl.conf" ]; then
		# host= 규칙의 주소. ztgate-hosts.timer 가 풀어 쓴다 (ADR 0016). 파일이 없으면 이름 규칙은 아직 아무것에도 맞지 않는다.
		args=(-H "$ETC/acl-hosts" "${args[@]}")
		args+=("$ETC/acl.conf")
		sha256sum < "$ETC/acl.conf" | cut -d' ' -f1 > /run/ztgate/acl.applied
	else
		echo none > /run/ztgate/acl.applied
	fi

	# stdout 이 journal 로 가면 printf 가 블록 버퍼링된다. 줄 단위로 바꾼다.
	exec stdbuf -oL -eL "$SERVER" "${args[@]}"
	;;

tun-up)
	pid=$2
	dev=

	# tun 이름은 커널이 정한다. 서버 프로세스가 연 fd 에서 직접 읽는다.
	for _ in $(seq 50); do
		kill -0 "$pid" 2>/dev/null || { echo "vpn_server exited during startup" >&2; exit 1; }
		dev=$(awk '/^iff:/ { print $2; exit }' /proc/"$pid"/fdinfo/* 2>/dev/null || true)
		[ -n "$dev" ] && break
		sleep 0.1
	done
	[ -n "$dev" ] || { echo "vpn_server did not open a tun device" >&2; exit 1; }

	ip addr add "$TUN_IP/$PREFIX" dev "$dev"
	if [ -n "${TUN6_PREFIX:-}" ]; then
		# 점대점 장치라 주소 중복 검사(DAD)를 기다릴 이웃이 없다. nodad 로 바로 쓴다.
		ip -6 addr add "$(tun6_addr)/64" dev "$dev" nodad
	fi
	ip link set "$dev" mtu "$MTU" up
	echo "tun up: $dev $TUN_IP/$PREFIX${TUN6_PREFIX:+ $(tun6_addr)/64} mtu $MTU"

	# 터널 밖으로의 전달은 server.env 에 FORWARD_OUT 을 적은 경우에만 켠다.
	if [ -n "${FORWARD_OUT:-}" ]; then
		forward_up "$dev"
		if [ -n "${TUN6_PREFIX:-}" ]; then
			forward6_up "$dev"
		fi
	fi
	;;

forward-down)
	# 서비스가 내려가면 우리가 넣은 규칙도 뺀다. 남겨 두면 다음에 같은 이름으로 뜬 다른
	# 인터페이스에 걸린다. 표 하나에 모아 뒀으므로 그 표만 지우면 된다.
	nft delete table ip ztgate 2>/dev/null || true
	nft delete table ip6 ztgate6 2>/dev/null || true
	;;

*)
	echo "usage: $0 run | tun-up <pid> | forward-down" >&2
	exit 1
	;;
esac
