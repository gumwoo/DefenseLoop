"""같은 로그에 사건 ID와 근거 ID만 바꿔 물어, 모델의 불확실성이 얼마나 갈리는지 본다. 사건은 생기지 않는다.

    kubectl --context kind-defenseloop -n defenseloop port-forward deployment/agent 18098:8091
    python experiments/run-demo-rehearsal/ask_ids.py <결과 파일> <sqli|xss> <횟수>

ID는 실제와 같은 모양(UUID, ev-waf-<번호>)이고 순서대로 정한다. 다시 돌려도 같은 ID로 묻는다.
"""

import json
import random
import sys
import urllib.request
import uuid

SQLI = "')) UNION SELECT id,email,password,4,5,6,7,8,9,10 FROM Users--"
XSS = "<script>alert(document.cookie)</script>"
LOGS = {
    "sqli": (
        "q=%27%29%29%20UNION%20SELECT%20id,email,password,4,5,6,7,8,9,10%20FROM%20Users--",
        SQLI,
        {
            "942100": "s)UEn",
            "942190": "UNION SELECT",
            "942270": "UNION SELECT id,email,password,4,5,6,7,8,9,10 FROM",
            "942360": "')) UNION SELECT",
        },
    ),
    "xss": (
        "q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
        XSS,
        {
            "941100": "XSS data",
            "941110": "<script>",
            "941160": "<script",
            "941180": "document.cookie",
            "941390": "alert(",
        },
    ),
}
out_path, attack, times = sys.argv[1], sys.argv[2], int(sys.argv[3])
query, value, found = LOGS[attack]
log = {
    "occurredAt": "2026-12-26T11:20:50.811888Z",
    "method": "GET",
    "path": "/rest/products/search",
    "query": query,
    "action": "ALLOW",
    "stoppedBy": None,
    "matchedRules": list(found),
    "matchedData": [{"ruleId": r, "text": f"Matched Data: {d} found within ARGS:q: {value}"} for r, d in found.items()],
}
ids = random.Random(20261226)
with open(out_path, "a", encoding="utf-8", newline="\n") as out:
    for _ in range(times):
        incident, event = str(uuid.UUID(int=ids.getrandbits(128), version=4)), ids.randrange(3000, 9999)
        body = {
            "incidentId": incident,
            "assets": ["asset-juice-shop"],
            "templates": ["waf-rule-block-v1", "waf-rule-count-v1", "NO_ACTION", "MANUAL_REQUIRED"],
            "evidence": [
                {"id": f"ev-waf-{event}", "source": "WAF_LOG", "content": json.dumps(log, ensure_ascii=False)}
            ],
        }
        request = urllib.request.Request(
            "http://127.0.0.1:18098/analyze", json.dumps(body).encode(), {"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=180) as response:
            answer = json.load(response)
        said = json.loads(answer["output"])
        print(attack, event, said["templateId"], said.get("uncertainty"), round(answer["seconds"], 1), flush=True)
        out.write(
            json.dumps({"attack": attack, "incidentId": incident, "event": event, "answer": answer}, ensure_ascii=False)
            + "\n"
        )
        out.flush()
