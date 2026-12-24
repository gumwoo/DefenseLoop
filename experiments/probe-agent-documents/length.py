"""한 사건에 로그가 20건까지 붙으면 입력이 문맥 길이를 넘는지, 넘으면 서버가 어떻게 답하는지 본다.

학습 분할의 로그를 모아 만든 입력이라 실제 사건이 아니다. 답은 한 토큰만 받는다. run.py와 같은 환경 변수로 실행한다:
  uv run --project services/agent python experiments/probe-agent-documents/length.py
"""

import json
from dataclasses import replace
from pathlib import Path

from defenseloop_agent.analysis import WAF_LOG, analyze, messages
from defenseloop_agent.generated.analysis_request import AnalysisRequest
from defenseloop_agent.model import NoAnswer, configured

HERE = Path(__file__).parent
INPUTS = HERE.parents[1] / "experiments/run-agent-v1-local/inputs/train.jsonl"


def main() -> None:
    with INPUTS.open(encoding="utf-8") as lines:
        inputs = [AnalysisRequest.model_validate_json(line) for line in lines]
    logs = sorted((e for asked in inputs for e in asked.evidence if e.source == WAF_LOG), key=lambda e: len(e.content))
    documents = [e for e in inputs[0].evidence if e.source != WAF_LOG]
    middle = len(logs) // 2
    # 가운데 길이의 로그 20건과 가장 긴 로그 20건. 뒤의 것은 요청자가 길게 보낸 경우에 가깝다.
    picks = {"middle": logs[middle - 10 : middle + 10], "longest": logs[-20:]}
    model = replace(configured(), max_tokens=1)
    rows = []
    for name, picked in picks.items():
        for count in (1, 5, 10, 20):
            for knowledge in ([], documents):
                asked = inputs[0].model_copy(update={"evidence": [*picked[:count], *knowledge]})
                row: dict[str, object] = {"logs": name, "count": count, "documents": len(knowledge)}
                row["characters"] = sum(len(message["content"]) for message in messages(asked))
                try:
                    row["promptTokens"] = analyze(model, asked).prompt_tokens
                except NoAnswer as error:
                    row["error"] = str(error)
                rows.append(row)
                print(row, flush=True)
    text = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
    (HERE / "results/length.jsonl").write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
