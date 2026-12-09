#!/usr/bin/env python3
"""tools/trial/reset_server.py 를 가짜 ztgate_ctl 에 대고 돌린다: 접두어가 맞는 기기와 코드만,
--yes 일 때만 지우는지, 짧은 접두어와 ctl 의 실패를 거절하는지.

    python3 test/trial_reset_check.py
"""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESET = os.path.join(ROOT, "tools", "trial", "reset_server.py")

# 가짜 ztgate_ctl: 상태는 STATE 의 JSON. 받은 명령을 calls 에 적는다.
FAKE = r'''#!/usr/bin/env python3
import json, os, sys
path = os.environ["STATE"]
s = json.load(open(path))
req = json.load(sys.stdin)
s["calls"].append(req["cmd"])
cmd = req["cmd"]
if cmd in s.get("fail", []):
    out = {"ok": False, "error": "%s refused" % cmd}
elif cmd == "device_list":
    out = {"ok": True, "devices": s["devices"]}
elif cmd == "enroll_list":
    out = {"ok": True, "pending": s["pending"]}
elif cmd == "device_remove":
    s["devices"] = [d for d in s["devices"] if d["id"] != req["id"]]
    out = {"ok": True, "removed": req["id"]}
elif cmd == "enroll_revoke":
    s["pending"] = [e for e in s["pending"] if e["id"] != req["id"]]
    out = {"ok": True, "revoked": req["id"]}
else:
    out = {"ok": False, "error": "unknown command"}
json.dump(s, open(path, "w"))
print(json.dumps(out))
'''

failed = 0


def expect(name, got, want):
    global failed
    ok = got == want
    print("%-4s %-52s %s" % ("ok" if ok else "FAIL", name, got if ok else "%r (want %r)" % (got, want)))
    failed += not ok


def fresh(d, fail=()):
    state = {
        "calls": [],
        "fail": list(fail),
        "devices": [
            {"id": "aa" * 16, "label": "trial-1", "tunnel_ip": "10.0.0.11"},
            {"id": "bb" * 16, "label": "trial-2", "tunnel_ip": "10.0.0.12"},
            {"id": "cc" * 16, "label": "alice-laptop", "tunnel_ip": "10.0.0.13"},
            {"id": "dd" * 16, "label": "", "tunnel_ip": "10.0.0.14"},
        ],
        "pending": [
            {"id": "ee" * 8, "label": "trial-3", "tunnel_ip": "10.0.0.15"},
            {"id": "ff" * 8, "label": "bob", "tunnel_ip": "10.0.0.16"},
        ],
    }
    with open(os.path.join(d, "state.json"), "w") as f:
        json.dump(state, f)


def run(d, *args):
    env = dict(os.environ, STATE=os.path.join(d, "state.json"))
    p = subprocess.run([sys.executable, RESET, "--ctl", os.path.join(d, "ctl"), *args],
                       capture_output=True, text=True, env=env)
    with open(os.path.join(d, "state.json")) as f:
        return p.returncode, p.stdout + p.stderr, json.load(f)


def main():
    with tempfile.TemporaryDirectory() as d:
        ctl = os.path.join(d, "ctl")
        with open(ctl, "w") as f:
            f.write(FAKE.replace("#!/usr/bin/env python3", "#!" + sys.executable, 1))
        os.chmod(ctl, 0o755)

        fresh(d)
        code, out, s = run(d, "trial-")
        expect("without --yes: exit 0", code, 0)
        expect("without --yes: lists the trial's devices and code", out.count("trial-"), 3)
        expect("without --yes: removes nothing", (len(s["devices"]), len(s["pending"])), (4, 2))
        expect("without --yes: only list commands", sorted(set(s["calls"])), ["device_list", "enroll_list"])

        code, out, s = run(d, "trial-", "--yes")
        expect("--yes: exit 0", code, 0)
        expect("--yes: the others' devices stay", [x["label"] for x in s["devices"]], ["alice-laptop", ""])
        expect("--yes: the others' codes stay", [x["label"] for x in s["pending"]], ["bob"])
        expect("--yes: says nothing is left", "nothing left" in out, True)

        code, out, s = run(d, "trial-", "--yes")
        expect("again: nothing to do", (code, "nothing labelled" in out), (0, True))

        fresh(d)
        code, out, s = run(d, "tr", "--yes")
        expect("a two-character prefix is refused", (code != 0, len(s["devices"]), s["calls"]), (True, 4, []))

        fresh(d, fail=["device_remove"])
        code, out, s = run(d, "trial-", "--yes")
        expect("a ctl failure stops with its error", (code != 0, "device_remove refused" in out), (True, True))

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
