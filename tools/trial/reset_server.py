#!/usr/bin/env python3
"""처음 쓰는 사람 시험이 서버에 남긴 것을 지운다 (docs/trial/scenarios.md 의 "되돌리기").

    sudo tools/trial/reset_server.py trial-            # 무엇을 지울지 보이기만 한다
    sudo tools/trial/reset_server.py trial- --yes      # 지운다

이름표(label)가 접두어로 시작하는 기기와, 아직 쓰이지 않은 등록 코드를 지운다. ztgate_ctl 의
device_list / enroll_list 로 찾고 device_remove / enroll_revoke 로 지우므로, 운영 콘솔과 MCP 로 지운 것과
같다 (감사 로그에 남고, 서버는 끊지 않고 다시 읽는다). 접두어는 세 글자 이상이어야 한다 — 빈 접두어로
모든 기기를 지우는 일을 막는다. ACL 은 건드리지 않는다.
"""

import argparse
import json
import subprocess
import sys

MIN_PREFIX = 3


def ctl(path, cmd, **args):
    req = json.dumps({"cmd": cmd, **args})
    p = subprocess.run([path], input=req, capture_output=True, text=True, timeout=60)
    try:
        out = json.loads(p.stdout)
    except ValueError:
        sys.exit("reset_server: %s %s gave no JSON (exit %d): %s" % (path, cmd, p.returncode, p.stderr.strip()))
    if not out.get("ok"):
        sys.exit("reset_server: %s failed: %s" % (cmd, out.get("error")))
    return out


def main():
    ap = argparse.ArgumentParser(description="Remove the devices and pending enrollment codes of a usability trial.")
    ap.add_argument("prefix", help="label prefix of the trial's devices and codes, e.g. trial-")
    ap.add_argument("--yes", action="store_true", help="remove them (without it, only list)")
    ap.add_argument("--ctl", default="/usr/sbin/ztgate_ctl", help="ztgate_ctl to call (default %(default)s)")
    a = ap.parse_args()

    if len(a.prefix) < MIN_PREFIX:
        sys.exit("reset_server: the prefix must be at least %d characters" % MIN_PREFIX)

    devices = [d for d in ctl(a.ctl, "device_list")["devices"] if (d.get("label") or "").startswith(a.prefix)]
    pending = [e for e in ctl(a.ctl, "enroll_list")["pending"] if (e.get("label") or "").startswith(a.prefix)]

    for d in devices:
        print("device  %s  %-32s %s" % (d["id"], d["label"], d.get("tunnel_ip", "")))
    for e in pending:
        print("code    %s  %-32s %s" % (e["id"], e["label"], e.get("tunnel_ip", "")))
    if not devices and not pending:
        print("reset_server: nothing labelled %s*" % a.prefix)
        return 0
    if not a.yes:
        print("reset_server: %d device(s), %d code(s); run again with --yes to remove them" % (len(devices), len(pending)))
        return 0

    for d in devices:
        ctl(a.ctl, "device_remove", id=d["id"])
    for e in pending:
        ctl(a.ctl, "enroll_revoke", id=e["id"])

    left = [d for d in ctl(a.ctl, "device_list")["devices"] if (d.get("label") or "").startswith(a.prefix)]
    left += [e for e in ctl(a.ctl, "enroll_list")["pending"] if (e.get("label") or "").startswith(a.prefix)]
    if left:
        sys.exit("reset_server: %d still left after removing" % len(left))
    print("reset_server: removed %d device(s), %d code(s); nothing left" % (len(devices), len(pending)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
