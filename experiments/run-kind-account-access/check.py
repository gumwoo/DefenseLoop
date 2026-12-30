"""kind의 Coraza로 계정 번호가 적힌 요청을 보내고 DB에 센 결과를 읽는다.

python experiments/run-kind-account-access/check.py <첫 계정> <끝 계정> <기다릴 계정 수>
"""
import base64
import http.client
import json
import subprocess
import sys
import time

KUBECTL = ["kubectl", "--context", "kind-defenseloop"]
first, last, expected = map(int, sys.argv[1:4])


def sql(query):
    out = subprocess.run(
        [*KUBECTL, "-n", "defenseloop", "exec", "postgres-0", "--", "psql", "-U", "defenseloop", "-d", "defenseloop", "-AtF", "|", "-c", query],
        capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    if out.returncode:
        sys.exit(out.stderr)
    return out.stdout.strip()


def part(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


forward = subprocess.Popen([*KUBECTL, "-n", "lab", "port-forward", "service/coraza", "18090:8080"], stdout=subprocess.PIPE, text=True)
try:
    print(forward.stdout.readline().strip())
    for account in range(first, last + 1):
        # 서명 없는 지어낸 토큰. 계정 번호만 다르다.
        token = f"{part({'typ': 'JWT', 'alg': 'none'})}.{part({'data': {'id': account}})}."
        connection = http.client.HTTPConnection("localhost", 18090, timeout=10)
        connection.request("GET", "/api/Addresss", headers={
            "Authorization": "Bearer " + token, "User-Agent": "account-check", "Accept": "application/json"})
        response = connection.getresponse()
        body = response.read()
        rows = len(json.loads(body)["data"]) if response.status == 200 else None
        print(f"account {account}: {response.status}, addresses {rows}")
        connection.close()
finally:
    forward.terminate()

COUNT = "SELECT count(DISTINCT value_sha256) FROM lookup_minute WHERE api = 'address-list' AND minute > now() - interval '10 minutes'"
start = time.time()
while (counted := int(sql(COUNT))) < expected and time.time() - start < 50:
    time.sleep(3)
time.sleep(3)
print(f"counted accounts in 10 min: {counted} (waited {time.time() - start:.0f}s)")
print("by client:", sql("SELECT client, count(DISTINCT value_sha256), sum(request_count) FROM lookup_minute WHERE api = 'address-list' GROUP BY client"))
print("incidents:", sql("SELECT i.id, i.title, i.state, i.risk_level, i.created_at FROM lookup_incident l JOIN incident i ON i.id = l.incident_id WHERE l.api = 'address-list'") or "none")
