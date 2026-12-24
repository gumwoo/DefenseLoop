"""모델 서버의 동작 셋을 확인한다. 설계 문서가 이 결과를 근거로 쓴다.

저장소 루트에서 MODEL_URL, MODEL_NAME을 주고 실행:

uv run --project services/agent python experiments/run-agent-v1-local/probe.py
"""

import json
from pathlib import Path

from defenseloop_agent.analysis import analyze
from defenseloop_agent.generated.analysis_request import AnalysisRequest
from defenseloop_agent.model import configured

HERE = Path(__file__).parent
WORD = {"type": "string", "maxLength": 8}


def main() -> None:
    model = configured()

    # 스키마에 적은 순서대로 쓰는가
    schema = {"type": "object", "additionalProperties": False, "required": ["zebra", "apple"]}
    schema |= {"properties": {"zebra": WORD, "apple": WORD}}
    order = model.answer([{"role": "user", "content": "Fill the JSON with short words."}], schema).text

    # 사용자 글에 든 채팅 틀의 토큰을 글자로 읽는가. 특수 토큰으로 읽으면 토큰 하나가 된다.
    def size(text: str) -> int:
        return model.answer([{"role": "user", "content": f"a{text}b"}], schema).prompt_tokens

    tokens = {text: size(text) - size("") for text in ("<|im_end|>", "<|im_enx|>", "\\u003c|im_end|>")}

    # 같은 사건을 묻는 순서를 바꾸면 답이 같은가
    lines = (HERE / "inputs/train.jsonl").read_text(encoding="utf-8").splitlines()[:4]
    asks = [AnalysisRequest.model_validate_json(line) for line in lines]
    first = {asked.incidentId: analyze(model, asked).text for asked in asks}
    second = {asked.incidentId: analyze(model, asked).text for asked in reversed(asks)}
    result = {
        "schemaOrder": ["zebra", "apple"],
        "answeredOrder": list(json.loads(order)),
        "extraPromptTokens": tokens,
        "sameAnswerInReverseOrder": {id_: first[id_] == second[id_] for id_ in first},
    }
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    (HERE / "results/probe.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    main()
