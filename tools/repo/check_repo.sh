#!/usr/bin/env bash
# build_repo.sh 가 만든 저장소에서 apt 와 dnf 가 실제로 설치하는지, 다른 키와 바뀐 패키지는 거절하는지 본다.
#
#   tools/repo/check_repo.sh <패키지 폴더>
#
# 버리는 키를 만들어 서명하고, 사이트를 127.0.0.1:8765 로 띄운 뒤 ubuntu:24.04 와 rockylinux:9 컨테이너
# (--network host)에서 ztgate-connector 를 설치한다. docker 와 build_repo.sh 가 쓰는 도구가 있어야 한다.

set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <packages-dir>" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
PKG=$(cd "$1" && pwd)
PORT=8765
URL=http://127.0.0.1:$PORT
WORK=$(mktemp -d)
SERVER=

cleanup() {
	[ -n "$SERVER" ] && kill "$SERVER" 2> /dev/null || true
	rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "check_repo: FAIL: $*" >&2; exit 1; }

export GNUPGHOME="$WORK/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key 'ztgate repo check <check@example.invalid>' ed25519 sign 1d 2> /dev/null
KEY=$(gpg --batch --list-keys --with-colons | awk -F: '/^fpr/ { print $10; exit }')

ZTGATE_REPO_KEY=$KEY ZTGATE_REPO_URL=$URL "$HERE/build_repo.sh" "$PKG" "$WORK/site"

serve() {
	[ -n "$SERVER" ] && kill "$SERVER" 2> /dev/null && wait "$SERVER" 2> /dev/null || true
	python3 -m http.server --bind 127.0.0.1 --directory "$1" "$PORT" > /dev/null 2>&1 &
	SERVER=$!
	for _ in $(seq 50); do curl -fsS "$URL/ztgate.asc" > /dev/null 2>&1 && return; sleep 0.1; done
	fail "the site did not come up"
}

serve "$WORK/site"

# apt: 서명한 키로는 설치하고, 다른 키로는 InRelease 를 거절한다.
docker run --rm --network host -e URL="$URL" ubuntu:24.04 bash -euc '
	apt-get update -qq > /dev/null
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates gnupg > /dev/null 2>&1
	install -d /etc/apt/keyrings
	curl -fsS "$URL/ztgate.sources" -o /etc/apt/sources.list.d/ztgate.sources

	export GNUPGHOME=$(mktemp -d)
	gpg --batch --quiet --passphrase "" --quick-gen-key other ed25519 sign 1d 2> /dev/null
	gpg --batch --export other > /etc/apt/keyrings/ztgate.gpg
	apt-get update > /dev/null 2>&1 || true
	if apt-cache show ztgate-connector > /dev/null 2>&1; then echo "apt: took the repo with the wrong key"; exit 1; fi
	echo "ok   apt: a repo signed with another key is refused"

	curl -fsS "$URL/ztgate.gpg" -o /etc/apt/keyrings/ztgate.gpg
	apt-get update > /dev/null
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ztgate-connector > /dev/null 2>&1
	dpkg -s ztgate-connector | grep -q "^Status: install ok installed"
	echo "ok   apt: installs ztgate-connector from the signed repo"
' || fail "apt"

# dnf: repomd.xml 과 패키지 서명을 모두 확인하고 설치한다.
docker run --rm --network host -e URL="$URL" rockylinux:9 bash -euc '
	curl -fsS "$URL/ztgate.repo" -o /etc/yum.repos.d/ztgate.repo
	grep -qx "repo_gpgcheck=1" /etc/yum.repos.d/ztgate.repo
	dnf -y -q install ztgate-connector > /dev/null 2>&1
	rpm -q ztgate-connector > /dev/null
	rpm -qi ztgate-connector | grep -q "^Signature *: .*Key ID"
	echo "ok   dnf: installs ztgate-connector, signed, from the signed repo"
' || fail "dnf"

# 저장소의 rpm 을 한 바이트 바꾸면 dnf 가 설치하지 않는다.
cp -r "$WORK/site" "$WORK/bad"
f=$(ls "$WORK"/bad/rpm/ztgate-connector-*.rpm)
printf x | dd of="$f" bs=1 seek=$(( $(stat -c %s "$f") - 100 )) conv=notrunc 2> /dev/null
serve "$WORK/bad"
docker run --rm --network host -e URL="$URL" rockylinux:9 bash -uc '
	curl -fsS "$URL/ztgate.repo" -o /etc/yum.repos.d/ztgate.repo
	dnf -y -q install ztgate-connector > /dev/null 2>&1
	if rpm -q ztgate-connector > /dev/null; then echo "dnf: installed a tampered rpm"; exit 1; fi
	echo "ok   dnf: a tampered rpm is refused"
' || fail "dnf tampered"

echo "check_repo: all checks passed"
