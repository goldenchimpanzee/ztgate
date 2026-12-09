#!/usr/bin/env bash
# 서버와 커넥터 패키지로 GPG 서명한 apt / dnf 저장소를 만든다.
#
#   ZTGATE_REPO_KEY=<키 ID> ZTGATE_REPO_URL=https://<owner>.github.io/ztgate \
#       tools/repo/build_repo.sh <패키지 폴더> <사이트 폴더>
#
# 패키지 폴더의 *.deb, *.rpm 을 모두 넣는다. 서명 키는 지금의 GNUPGHOME 에 비밀키로 있어야 한다
# (CI 는 저장소 Secrets 의 ZTGATE_REPO_GPG_KEY 를 임시 GNUPGHOME 에 들인다). 키에 암호를 두지 않는다.
#
# 사이트 폴더에 생기는 것 (GitHub Pages 에 그대로 올린다):
#
#   ztgate.asc, ztgate.gpg        공개키 (글, 이진). apt 의 signed-by 는 이진을, dnf 는 글을 읽는다
#   deb/pool/main/*.deb           apt 저장소. Release 를 InRelease(clearsign)와 Release.gpg 로 서명한다
#   deb/dists/stable/...
#   rpm/*.rpm, rpm/repodata/      dnf 저장소. 패키지마다 rpmsign 으로, repomd.xml 은 따로 서명한다
#   ztgate.repo                   dnf 의 저장소 파일 (/etc/yum.repos.d/ 에 둔다)
#   ztgate.sources                apt 의 저장소 파일 (/etc/apt/sources.list.d/ 에 둔다)
#
# 필요한 것: gpg, dpkg-scanpackages(dpkg-dev), apt-ftparchive(apt-utils), rpmsign(rpm), createrepo_c.

set -euo pipefail

die() { echo "build_repo: $*" >&2; exit 1; }

[ $# -eq 2 ] || die "usage: ZTGATE_REPO_KEY=<key id> ZTGATE_REPO_URL=<url> $0 <packages-dir> <site-dir>"
PKG=$(cd "$1" && pwd)
SITE=$2
KEY=${ZTGATE_REPO_KEY:?set ZTGATE_REPO_KEY to the signing key id}
URL=${ZTGATE_REPO_URL:?set ZTGATE_REPO_URL to where the site will be served}
URL=${URL%/}

for t in gpg dpkg-scanpackages apt-ftparchive rpmsign createrepo_c; do
	command -v "$t" > /dev/null || die "$t not found"
done
gpg --batch --list-secret-keys "$KEY" > /dev/null 2>&1 || die "no secret key $KEY in ${GNUPGHOME:-~/.gnupg}"

shopt -s nullglob
debs=("$PKG"/*.deb)
rpms=("$PKG"/*.rpm)
[ ${#debs[@]} -gt 0 ] || die "no .deb in $PKG"
[ ${#rpms[@]} -gt 0 ] || die "no .rpm in $PKG"

rm -rf "$SITE"
mkdir -p "$SITE"
SITE=$(cd "$SITE" && pwd)

gpg --batch --armor --export "$KEY" > "$SITE/ztgate.asc"
gpg --batch --export "$KEY" > "$SITE/ztgate.gpg"

# ---- apt ----------------------------------------------------------------------
# 배포판마다 나누지 않는다 (패키지는 libssl3 이상이면 어디서나 같다). 이름은 stable, 구성 요소는 main.
mkdir -p "$SITE/deb/pool/main" "$SITE/deb/dists/stable/main/binary-amd64"
cp "${debs[@]}" "$SITE/deb/pool/main/"
(
	cd "$SITE/deb"
	dpkg-scanpackages --arch amd64 --multiversion pool/ > dists/stable/main/binary-amd64/Packages 2> /dev/null
	gzip -9kn dists/stable/main/binary-amd64/Packages
	apt-ftparchive \
		-o APT::FTPArchive::Release::Origin=ztgate \
		-o APT::FTPArchive::Release::Label=ztgate \
		-o APT::FTPArchive::Release::Suite=stable \
		-o APT::FTPArchive::Release::Codename=stable \
		-o APT::FTPArchive::Release::Architectures=amd64 \
		-o APT::FTPArchive::Release::Components=main \
		release dists/stable > dists/stable/Release.tmp
	mv dists/stable/Release.tmp dists/stable/Release
	gpg --batch --yes --local-user "$KEY" --clearsign -o dists/stable/InRelease dists/stable/Release
	gpg --batch --yes --local-user "$KEY" --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
)
cat > "$SITE/ztgate.sources" <<EOF
Types: deb
URIs: $URL/deb
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/ztgate.gpg
EOF

# ---- dnf ----------------------------------------------------------------------
mkdir -p "$SITE/rpm"
cp "${rpms[@]}" "$SITE/rpm/"
rpmsign --addsign --define "__gpg $(command -v gpg)" --define "_gpg_name $KEY" --define "_gpg_path ${GNUPGHOME:-$HOME/.gnupg}" "$SITE"/rpm/*.rpm > /dev/null
createrepo_c --quiet "$SITE/rpm"
gpg --batch --yes --local-user "$KEY" --armor --detach-sign -o "$SITE/rpm/repodata/repomd.xml.asc" "$SITE/rpm/repodata/repomd.xml"
cat > "$SITE/ztgate.repo" <<EOF
[ztgate]
name=ztgate
baseurl=$URL/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$URL/ztgate.asc
EOF

echo "build_repo: $SITE (${#debs[@]} deb, ${#rpms[@]} rpm, key $KEY)"
