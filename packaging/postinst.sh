#!/bin/sh
# 패키지를 설치하거나 올린 뒤 한 번 (DEB 의 postinst, RPM 의 %post 가 부른다). mcp/install.sh 의 설정
# 만들기와 같다. 있는 것은 건드리지 않는다 — 업그레이드해도 기기 목록과 서버 키가 그대로다.
# 서비스를 켜지는 않는다. 관리자가 sudo ztgate setup 으로 값을 정하고 방화벽을 열고 서비스를 켠다.
set -e

ETC=/etc/ztgate
install -d -m 700 "$ETC"
if [ ! -e "$ETC/server.env" ]; then
	# TUN6_PREFIX: 터널 안 IPv6 의 대역 (ADR 0018). 장비마다 다른 ULA 가 되게 무작위 40비트로 만들어 두고,
	# 쓰려면 주석을 푼다.
	ula=$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n')
	ula=$(printf 'fd%s:%s:%s' "$(echo "$ula" | cut -c1-2)" "$(echo "$ula" | cut -c3-6)" "$(echo "$ula" | cut -c7-10)")
	printf 'PORT=9000\nTUN_IP=10.0.0.1\nPREFIX=24\nMTU=1400\n# FORWARD_OUT=eth0\n# SESSION_LIFETIME=3600\n# TCP_PORT=9000\n# WORKERS=1\n# STATEFUL=1\n# PUBLIC_ADDRESS=vpn.example.com\n# TUN6_PREFIX=%s::/64\n' "$ula" > "$ETC/server.env"
	chmod 600 "$ETC/server.env"
fi
if [ ! -e "$ETC/devices.conf" ]; then
	printf '# id (32 hex)  key (64 hex 또는 p256:<공개키>)  tunnel-ip  requirements  # label\n' > "$ETC/devices.conf"
	chmod 600 "$ETC/devices.conf"
fi
# 서버 키. 처음 한 번만 — 바꾸면 등록 코드로 올라온 기기가 모두 다시 등록해야 한다.
if [ ! -e "$ETC/server.key" ]; then
	/opt/ztgate/server/bin/vpn_server genkey "$ETC/server.key" > /dev/null
fi

# 서버는 ztgate 계정으로 돈다. 계정을 만들고 /etc/ztgate 를 그 소유로, 콘솔 계정은 /etc/ztgate-console 로.
/opt/ztgate/libexec/ztgate-user.sh

if command -v systemctl > /dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
	# 돌고 있던 서버는 새 실행 파일로 다시 올린다. 세션은 DISCONNECT 를 받고 바로 다시 붙는다.
	if systemctl is-active --quiet ztgate.service; then
		systemctl restart ztgate.service || true
	fi
	# 콘솔과 지표 내보내기도 새 코드로 (켜져 있을 때만).
	systemctl try-restart ztgate-console.service ztgate-exporter.service || true
fi

# 처음 설치했거나 아직 켜지 않은 서버에만 다음 할 일을 알린다. 묻지는 않는다 (apt 와 dnf 가 멈추지 않게).
if ! { command -v systemctl > /dev/null 2>&1 && systemctl is-active --quiet ztgate.service; }; then
	echo "ztgate-server: 다음으로 sudo ztgate setup 을 실행합니다 (공개 주소, 포트, 방화벽, 서비스 켜기)."
fi
