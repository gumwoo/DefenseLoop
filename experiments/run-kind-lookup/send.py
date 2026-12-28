"""kind의 Coraza를 거쳐 Juice Shop의 보안 질문을 조회한다. 번호마다 다른 이메일을 두 번씩 보낸다.

kubectl --context kind-defenseloop -n lab port-forward service/coraza 18090:8080
python experiments/run-kind-lookup/send.py <처음 번호> <끝 번호>
"""

import datetime
import http.client
import sys

PATH = "/rest/user/security-question"
SHAPES = [
    ("GET", PATH + "?email={}"),
    ("GET", PATH + "?email={}"),
    ("HEAD", PATH + "?email={}"),
    ("GET", "/REST/User/Security-Question?email={}"),
    ("GET", PATH + "/?email={}"),
    ("GET", PATH + "?%65mail={}"),
    ("GET", PATH + "?email[]={}"),
    ("GET", PATH + "?[email]={}"),
    ("GET", PATH + "?a=1&email={}"),
    ("GET", "http://shop.local" + PATH + "?email={}"),
    ("GET", PATH + "?email={}"),
]
# Host가 IP거나 브라우저가 늘 보내는 헤더가 없으면 CRS 규칙에 걸려 다른 사건이 생긴다.
HEADERS = {
    "Host": "shop.local",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36",
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "ko-KR",
}

for number in range(int(sys.argv[1]), int(sys.argv[2]) + 1):
    method, target = SHAPES[(number - 1) % len(SHAPES)]
    target = target.format(f"lookup-check-{number:02d}%40example.com")
    for _ in range(2):
        connection = http.client.HTTPConnection("127.0.0.1", 18090, timeout=10)
        connection.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        for name, value in HEADERS.items():
            connection.putheader(name, value)
        connection.endheaders()
        response = connection.getresponse()
        body = response.read()
        connection.close()
    at = datetime.datetime.now(datetime.UTC).strftime("%H:%M:%S")
    print(at, number, method, target, response.status, len(body), flush=True)
