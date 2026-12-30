"""학습한 모델이 공격과 정상을 무엇을 보고 가르는지, 갈리는 토큰 하나의 확률로 잰다. 방법은 README.md에 있다.

저장소 루트에서 실행(모델 서버는 README.md처럼 띄운다):
  export LLAMA_URL=http://127.0.0.1:11439 LLAMA_KEY=<서버에 준 키>
  uv run --project services/agent python experiments/probe-attack-or-benign/ask.py control s1-v3
  uv run --project services/agent python experiments/probe-attack-or-benign/ask.py swap s1-v3
  uv run --project services/agent python experiments/probe-attack-or-benign/ask.py trained s1-v3

고정 테스트, hold-out, 외부 시험 세트는 읽지 않는다.
"""

import argparse
import hashlib
import json
import math
import os
import urllib.request
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from defenseloop_agent.analysis import messages
from defenseloop_agent.generated.analysis_request import AnalysisRequest

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
INPUTS = ROOT / "experiments/run-a4-a5-gpu/inputs/validation.jsonl"
TRUTHS = ROOT / "eval/golden-v1/main/incidents.jsonl"
TRAINING = ROOT / "training/s1-v3"
TRAINED = ROOT / "experiments/run-lora-gpu/results/full-s1-v3-result.json"
# 서버를 띄울 때 --lora에 적은 순서
ADAPTERS = {"s1-v2": 0, "s1-v3": 1}
# 값을 넣을 사건. 비밀번호 재설정의 answer이고, 붙은 문서에 942 규칙 넷의 설명이 있다.
PLACE = "02acec38-41e7-5f84-be7f-1c13ce74d8c1"
# 이름: (판정, 걸린 규칙)
SWAPS = {
    "통과 942190": ("matched", ["942190"]),
    "통과 942100": ("matched", ["942100"]),
    "통과 942290": ("matched", ["942290"]),
    "통과 3개": ("matched", ["942100", "942151", "942190"]),
    "통과 5개": ("matched", ["942100", "942151", "942190", "942350", "942540"]),
    "막힘 942190": ("content", ["942190"]),
    "막힘 942100": ("content", ["942100"]),
}
EACH = 14
Row = dict[str, Any]


def rows(path: Path) -> list[Row]:
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def prompt(asked: Row) -> str:
    said = messages(AnalysisRequest.model_validate(asked))
    return "".join(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>\n" for m in said) + "<|im_start|>assistant\n"


def beginning(asked: Row, rules: str, decision: str) -> str:
    """답을 갈리는 곳 바로 앞까지 정답대로 적어 둔다."""
    ids = json.dumps([e["id"] for e in asked["evidence"] if e["source"] == "WAF_LOG"], separators=(",", ":"))
    facts = [("matchedRule", rules), ("wafDecision", decision), ("assetExposed", "exposed")]
    said = ",".join(f'{{"evidenceIds":{ids},"field":"{name}","value":"{value}"}}' for name, value in facts)
    if decision == "content":
        return '{"findings":[' + said.removesuffix('"}')
    return '{"findings":[' + said + f',{{"evidenceIds":{ids},"field":"'


def lean(asked: Row, rules: str, decision: str, model: str) -> float:
    """공격 쪽 토큰과 정상 쪽 토큰의 로그 확률 차이. 양수면 공격이다.

    학습한 모델은 유형에 맞는 항목만 적으므로 넷째 항목에서 갈린다. 통과한 요청은 appImpact(공격)와 blockScope(정상),
    막힌 요청은 목록을 끝내는 것(공격)과 항목을 더 적는 것(정상)이다.
    """
    adapter = ADAPTERS[model]
    body = {
        "prompt": prompt(asked) + beginning(asked, rules, decision),
        "n_predict": 1,
        "temperature": 0,
        "n_probs": 60,
        "cache_prompt": True,
        "lora": [{"id": number, "scale": float(number == adapter)} for number in (0, 1)],
    }
    request = urllib.request.Request(
        os.environ["LLAMA_URL"] + "/completion",
        json.dumps(body).encode(),
        {"Content-Type": "application/json", "Authorization": f"Bearer {os.environ['LLAMA_KEY']}"},
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        found = json.load(response)["completion_probabilities"][0]["top_logprobs"]
    attack, benign = chances(found, decision)
    return math.log(attack or 1e-9) - math.log(benign or 1e-9)


def chances(found: list[Row], decision: str) -> tuple[float, float]:
    """다음 토큰의 후보에서 공격 쪽과 정상 쪽의 확률."""
    attack, benign = ('"}', '"},{') if decision == "content" else ("app", "block")

    def weight(start: str) -> float:
        def fits(token: str) -> bool:
            # "}는 "},{"의 앞부분이기도 해서, 목록을 끝내는 것만 센다
            return token == start or token.startswith(start + "]") if start == '"}' else token.startswith(start)

        return sum(math.exp(t["logprob"]) for t in found if fits(t["token"]))

    return weight(attack), weight(benign)


def validation() -> list[tuple[Row, Row]]:
    """검증 사건의 입력과 정답. 판정을 모르거나 걸린 규칙이 없는 3건은 뺀다."""
    asked = {row["incidentId"]: row for row in rows(INPUTS)}
    truths = [row for row in rows(TRUTHS) if row["split"] == "validation"]
    return [(asked[t["incidentId"]], t) for t in truths if t["findings"]["wafDecision"] in ("matched", "content")]


def control(model: str) -> Iterator[Row]:
    """검증 사건을 그대로 묻는다. GPU 서버의 답과 같은 쪽인지 본다."""
    for asked, truth in validation():
        facts = truth["findings"]
        yield {
            "incidentId": truth["incidentId"],
            "attack": truth["incidentType"] != "WAF_FALSE_POSITIVE",
            "wafDecision": facts["wafDecision"],
            "rules": facts["matchedRule"],
            "lean": lean(asked, facts["matchedRule"], facts["wafDecision"], model),
        }


def values() -> dict[str, bool]:
    """검증의 통과한 사건에서 인자에 든 값. 값마다 공격인지."""
    found: dict[str, bool] = {}
    for asked, truth in validation():
        if truth["findings"]["wafDecision"] != "matched":
            continue
        logs = [json.loads(e["content"]) for e in asked["evidence"] if e["source"] == "WAF_LOG"]
        texts = [m["text"] for log in logs for m in log["matchedData"] if " found within ARGS" in m["text"]]
        if texts:
            value = texts[0].split(" found within ", 1)[1].split(": ", 1)[1]
            found.setdefault(value, truth["incidentType"] != "WAF_FALSE_POSITIVE")
    return found


def swap(model: str) -> Iterator[Row]:
    """값과 규칙 목록을 따로 바꾼다. 지점, 문서, 시각은 모두 같다."""
    place = next(asked for asked, _ in validation() if asked["incidentId"] == PLACE)
    log = next(json.loads(e["content"]) for e in place["evidence"] if e["source"] == "WAF_LOG")
    for value, attack in values().items():
        for name, (decision, rules) in SWAPS.items():
            blocked = decision == "content"
            changed = log | {
                "action": "BLOCK" if blocked else "ALLOW",
                "stoppedBy": rules[0] if blocked else None,
                "matchedRules": [] if blocked else rules,
                "matchedData": [
                    {"ruleId": rule, "text": f"Matched Data: {value[:12]} found within ARGS:json.answer: {value}"}
                    for rule in rules
                ],
            }
            content = json.dumps(changed, ensure_ascii=False)
            evidence = [e | {"content": content} if e["source"] == "WAF_LOG" else e for e in place["evidence"]]
            yield {
                "value": value,
                "attack": attack,
                "rules": name,
                "lean": lean(place | {"evidence": evidence}, ",".join(rules), decision, model),
            }


def trained(model: str) -> Iterator[Row]:
    """학습할 때 본 레코드를 다시 묻는다. 막혔는지와 라벨이 같은 것끼리 묶어 EACH건씩, ID의 SHA-256 순서로 고른다."""
    documents = {row["id"]: row for row in rows(TRAINING / "documents.jsonl")}
    held = {group["group"] for group in json.loads(TRAINED.read_text("utf-8"))["train"]["data"]["validation"]}
    cells: dict[tuple[str, bool], list[tuple[Row, dict[str, str]]]] = defaultdict(list)
    for row in sorted(
        rows(TRAINING / "records.jsonl"),
        key=lambda row: hashlib.sha256(row["answer"]["incidentId"].encode()).hexdigest(),
    ):
        facts = {finding["field"]: finding["value"] for finding in row["answer"]["findings"]}
        if row["group"] not in held and facts["wafDecision"] in ("matched", "content"):
            cells[facts["wafDecision"], row["basis"]["label"] == "attack"].append((row, facts))
    for number in range(EACH):
        for decision, attack in sorted(cells):
            row, facts = cells[decision, attack][number]
            evidence = [documents[id_] for id_ in row["documentIds"]] + row["request"]["evidence"]
            yield {
                "incidentId": row["answer"]["incidentId"],
                "attack": attack,
                "wafDecision": decision,
                "rules": facts["matchedRule"],
                "lean": lean(row["request"] | {"evidence": evidence}, facts["matchedRule"], decision, model),
            }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("control", "swap", "trained"))
    parser.add_argument("model", choices=sorted(ADAPTERS))
    args = parser.parse_args()
    path = HERE / "results" / f"{args.what}-{args.model}.jsonl"
    with path.open("w", encoding="utf-8", newline="\n") as file:
        for row in {"control": control, "swap": swap, "trained": trained}[args.what](args.model):
            file.write(json.dumps(row, ensure_ascii=False) + "\n")
            file.flush()


if __name__ == "__main__":
    main()
