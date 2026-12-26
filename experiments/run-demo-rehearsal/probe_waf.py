"""지금 정책의 표지와 정상 검색을 1초마다 보내, 정책이 바뀐 순간을 UTC로 적는다. 공격은 보내지 않는다(사건이 안 생김).

표지는 규칙 파일의 해시이고, 맞으면 WAF가 418을 준다. 다른 값이 되면 그때부터 새 정책이다.
kubectl --context kind-defenseloop -n lab port-forward service/coraza 18090:8080
python experiments/run-demo-rehearsal/probe_waf.py <초>
"""

import datetime
import hashlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

HEADER = "X-DefenseLoop-Policy-Sha256"


def status(path, headers=None):
    try:
        request = urllib.request.Request("http://localhost:18090" + path, headers=headers or {})
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except OSError as error:
        return type(error).__name__


policy = subprocess.run(
    [
        "kubectl",
        "--context",
        "kind-defenseloop",
        "-n",
        "lab",
        "get",
        "configmap",
        "coraza-policy",
        "-o",
        r"jsonpath={.data.defenseloop\.conf}",
    ],
    capture_output=True,
    check=True,
).stdout  # 규칙 파일이 없으면(모두 관측) 빈 내용이다
marker = hashlib.sha256(policy).hexdigest()
print("marker", marker[:12], flush=True)
end = time.time() + int(sys.argv[1])
while time.time() < end:
    started = time.time()
    at = datetime.datetime.fromtimestamp(started, datetime.UTC).strftime("%H:%M:%S.%f")[:-3]
    print(
        at,
        f"old-policy={status('/', {HEADER: marker})}",
        f"normal={status('/rest/products/search?q=apple')}",
        flush=True,
    )
    time.sleep(max(0, 1 - (time.time() - started)))
