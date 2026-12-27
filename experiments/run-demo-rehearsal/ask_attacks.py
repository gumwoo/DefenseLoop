"""시연에 쓸 공격을 고르려고, 같은 로그를 에이전트에게 여러 번 묻는다. 사건은 생기지 않는다.

kubectl --context kind-defenseloop -n defenseloop port-forward deployment/agent 18098:8091
python experiments/run-demo-rehearsal/ask_attacks.py <사건 d59b9a32의 근거 파일> <결과 파일> <횟수>
"""

import json
import sys
import urllib.request
from pathlib import Path

evidence = dict(line.split("|", 1) for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines())
first, again, ten = evidence.values()
xss = json.loads(ten)
xss["query"] = "q=%3Cscript%3Ealert(document.cookie)%3C/script%3E"
found = {
    "941100": "XSS data",
    "941110": "<script>",
    "941160": "<script",
    "941180": "document.cookie",
    "941390": "alert(",
}
value = "<script>alert(document.cookie)</script>"
xss["matchedRules"] = list(found)
xss["matchedData"] = [
    {"ruleId": rule, "text": f"Matched Data: {data} found within ARGS:q: {value}"} for rule, data in found.items()
]
asks = {
    "sqli-as-in-incident": [first, again, ten],
    "sqli-ten-columns-once": [ten],
    "sqli-ten-columns-three": [ten, ten, ten],
    "xss-once": [json.dumps(xss, ensure_ascii=False)],
}
with Path(sys.argv[2]).open("a", encoding="utf-8", newline="\n") as out:
    for turn in range(int(sys.argv[3])):
        for name, logs in asks.items():
            body = {
                "incidentId": "00000000-0000-4000-8000-000000000001",
                "assets": ["asset-juice-shop"],
                "templates": ["waf-rule-block-v1", "waf-rule-count-v1", "NO_ACTION", "MANUAL_REQUIRED"],
                "evidence": [
                    {"id": f"ev-waf-{n}", "source": "WAF_LOG", "content": log} for n, log in enumerate(logs, 1)
                ],
            }
            request = urllib.request.Request(
                "http://127.0.0.1:18098/analyze", json.dumps(body).encode(), {"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(request, timeout=180) as response:
                answer = json.load(response)
            said = json.loads(answer["output"])
            row = [
                turn,
                name,
                said["templateId"],
                said.get("uncertainty"),
                said["incidentType"],
                round(answer["seconds"], 1),
            ]
            print(*row, flush=True)
            out.write(json.dumps({"turn": turn, "ask": name, "answer": answer}, ensure_ascii=False) + "\n")
            out.flush()
