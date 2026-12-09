#!/usr/bin/env python3
"""ACL 의 host= 이름을 풀어 서버의 주소 파일을 갈아 끼운다 (ADR 0016).

    sudo tools/hosts/ztgate_hosts.py [--acl /etc/ztgate/acl.conf] [--out /etc/ztgate/acl-hosts]
                                     [--state /var/lib/ztgate-hosts/state] [--hold 900]
                                     [--reload systemd|pid:<n>|none]

서버는 이름을 풀지 않는다. 단일 스레드 루프가 DNS 응답을 기다리는 동안 모든 터널이 멈추기
때문이다 (IdP 에 묻지 않는 것과 같은 까닭, ztgate_jwks.py). 그래서 이 도구가 서버 밖에서 푼다.
ztgate-hosts.timer 가 1분마다 부른다.

    1. acl.conf 의 목적지 칸에서 host=<이름> 을 모은다.
    2. 이름마다 이 장비의 resolver(getaddrinfo, A 와 AAAA)로 푼다. /etc/hosts 와 systemd-resolved 의
       분할 DNS 를 따른다. 한 이름에 TIMEOUT 초를 넘기면 실패로 본다. IPv6 의 링크 로컬 주소는
       터널 너머에서 닿을 수 없어 뺀다 (ADR 0018).
    3. 주소마다 마지막으로 본 시각을 state 에 적는다. 지난 --hold 초 안에 한 번이라도 나온 주소를
       모두 연다. 클라이언트가 캐시에 든 옛 주소나, 돌아가며 주는 다른 주소로 가도 막히지 않는다.
       풀이가 실패한 이름은 시각을 새로 적지 않으므로 마지막 주소가 hold 동안 남는다.
    4. 한 이름에 MAX_ADDRS 개까지, 최근에 본 것부터 적는다 (서버의 ACL_HOST_ADDRS).
    5. 쓸 내용이 지금 파일과 같으면 그대로 둔다. 다르면 옆에 새 파일을 쓰고 이름을 바꾼 뒤 서버에
       다시 읽게 한다.

TTL 은 따르지 않는다. getaddrinfo 가 주지 않는다. 표준 라이브러리만 쓴다.
"""

import argparse
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

MAX_ADDRS = 16          # server/include/acl.h 의 ACL_HOST_ADDRS
TIMEOUT = 10
NAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def acl_names(path):
    """acl.conf 의 목적지가 host= 인 이름들. 서버와 같이 소문자로 맞춘다. 틀린 이름은 서버가 거부하므로 건너뛴다."""
    names = set()
    try:
        with open(path) as f:
            for line in f:
                words = line.split("#", 1)[0].split()
                if len(words) >= 2 and words[1].startswith("host="):
                    name = words[1][5:].lower()
                    if NAME.match(name):
                        names.add(name)
    except FileNotFoundError:
        pass
    return names


def resolve(name):
    infos = socket.getaddrinfo(name, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    addrs = set()
    for family, _, _, _, sa in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        a = ipaddress.ip_address(sa[0].split("%", 1)[0])
        if not a.is_link_local:
            addrs.add(str(a))
    return sorted(addrs, key=addr_key)


def addr_key(a):
    """IPv4 를 먼저, 그다음 IPv6, 각각 숫자 순서."""
    ip = ipaddress.ip_address(a)
    return ip.version, int(ip)


def resolve_all(names):
    """{이름: [주소] 또는 None(실패)}. getaddrinfo 에는 제한 시간이 없어 이름마다 데몬 스레드에서 부르고
    모두 합쳐 TIMEOUT 초까지만 기다린다. 데몬 스레드라 멈춘 getaddrinfo 가 프로세스의 끝을 붙잡지 않는다
    (ThreadPoolExecutor 의 스레드는 끝날 때 기다린다)."""
    results = {}

    def work(name):
        try:
            results[name] = resolve(name)
        except (OSError, UnicodeError) as e:
            results[name] = e

    threads = [threading.Thread(target=work, args=(name,), daemon=True) for name in sorted(names)]
    for t in threads:
        t.start()
    deadline = time.monotonic() + TIMEOUT
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))

    out = {}
    for name in names:
        r = results.get(name, "timed out")
        if isinstance(r, list):
            out[name] = r
        else:
            print("ztgate_hosts: %s: %s" % (name, r), file=sys.stderr)
            out[name] = None
    return out


def load_state(path):
    try:
        with open(path) as f:
            state = json.load(f)
        if isinstance(state, dict):
            return {n: {a: float(t) for a, t in v.items()} for n, v in state.items() if isinstance(v, dict)}
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    return {}


def write_atomic(path, text, mode):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), mode)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except OSError:
        os.unlink(tmp)
        raise


def render(state, now, hold):
    """주소 파일의 내용. 이름과 주소의 순서를 정해 두어 같은 집합이면 같은 글이 된다."""
    lines = ["# ztgate_hosts.py: host= addresses seen in the last %ds (ADR 0016). Do not edit." % hold]
    for name in sorted(state):
        recent = sorted(state[name].items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_ADDRS]
        addrs = sorted((a for a, t in recent), key=addr_key)
        if addrs:
            lines.append(" ".join([name] + addrs))
    return "\n".join(lines) + "\n"


def reload_server(how):
    if how == "none":
        return
    if how == "systemd":
        subprocess.run(["systemctl", "reload", "ztgate"], check=True)
        return
    if how.startswith("pid:"):
        os.kill(int(how[4:]), signal.SIGHUP)
        return
    raise ValueError("--reload must be systemd, pid:<n> or none")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--acl", default="/etc/ztgate/acl.conf")
    ap.add_argument("--out", default="/etc/ztgate/acl-hosts")
    ap.add_argument("--state", default="/var/lib/ztgate-hosts/state")
    ap.add_argument("--hold", type=int, default=900, help="keep an address this many seconds after it was last seen")
    ap.add_argument("--reload", default="systemd", help="systemd (systemctl reload ztgate), pid:<n> (SIGHUP) or none")
    a = ap.parse_args()

    now = time.time()
    names = acl_names(a.acl)
    old = load_state(a.state)
    state = {}
    failed = 0
    for name, addrs in resolve_all(names).items():
        seen = dict(old.get(name, {}))
        if addrs is None:
            failed += 1
        else:
            for addr in addrs:
                seen[addr] = now
        # ACL 에서 빠진 이름은 잊는다. 지난 hold 안에 본 주소만 남긴다.
        state[name] = {addr: t for addr, t in seen.items() if now - t <= a.hold}

    write_atomic(a.state, json.dumps(state, indent=1, sort_keys=True) + "\n", 0o600)

    text = render(state, now, a.hold)
    try:
        with open(a.out) as f:
            if f.read() == text:
                print("ztgate_hosts: unchanged (%d names, %d failed)" % (len(names), failed))
                return 1 if failed else 0
    except OSError:
        pass

    write_atomic(a.out, text, 0o644)
    print("ztgate_hosts: updated %s (%d names, %d failed)" % (a.out, len(names), failed))
    reload_server(a.reload)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
