"""새 공격 유형 요청을 이 PC에 따로 띄운 Juice Shop과 Coraza에 보내고, 학습에 쓰지 않을 요청을 골라낸다.

  eval-train           평가용 세트 v1의 학습 분할. 전에 보낸 기록과 결과가 같은지 본다
  types-v1-train       새 유형 세트의 학습 분할
  types-v1-validation  새 유형 세트의 검증 분할

보내는 방법, 컨테이너, 멈추는 조건은 run-train-v1-local의 것을 그대로 쓴다. 관측과 차단으로 한 번씩 보낸다.
다 보낸 뒤 rules.json에 두 가지를 적는다.

  excluded  관측에서 명령 주입 규칙(932)에 하나라도 걸린 요청. 관측과 차단의 기록을 모두 쓰지 않는다(ADR-016)
  differs   걸린 규칙이 생성기의 예측과 다른 요청. 어떻게 할지는 docs/design/attack-coverage.md 7절에 있다

PUT이면 걸리는 규칙(911100)은 두 곳에 적지 않는다. 도중에 멈추면 rules.json이 없다. 그 폴더의 기록은 쓰지 않는다.

커밋한 results/와 섞이지 않게 비어 있는 폴더를 준다.
저장소 루트에서 실행: uv run --project services/agent python experiments/run-types-v1-local/run.py <결과 폴더>
"""

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
REQUESTS = ROOT / "waf" / "requests"
SPLIT_OF = {"types-v1-train": "train", "types-v1-validation": "validation"}
SETS = ("eval-train", *SPLIT_OF)
# 허용하지 않은 메서드 규칙. 값과 상관없이 PUT이면 걸려 예측에 넣지 않는다.
METHOD_RULE = "911100"
HOLDOUT_RULES = "932"

type Row = dict[str, Any]


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


base = load("run_train_v1", ROOT / "experiments" / "run-train-v1-local" / "run.py")
eval_v1 = base.eval_v1
load("types_v1_values", REQUESTS / "types_v1_values.py")  # types_v1이 import한다.
types_v1 = load("types_v1", REQUESTS / "types_v1.py")
base_items, base_environment = base.items, base.environment


def items(name: str) -> list[Any]:
    """시험 ID 순서로 보낸다. 이름이 SETS에 없으면 멈춘다."""
    if name == "eval-train":
        found: list[Any] = base_items(name)
        return found
    return sorted((item for item in types_v1.build_items() if item.split == SPLIT_OF[name]), key=eval_v1.test_id)


def environment(note: str) -> Row:
    found: Row = base_environment(note)
    hashes = found["requestSetSha256"]
    del hashes["train-v1/requests.jsonl"]
    text = (REQUESTS / "types-v1" / "requests.jsonl").read_text(encoding="utf-8")
    hashes["types-v1/requests.jsonl"] = hashlib.sha256(text.encode()).hexdigest()
    return found


def check_written() -> None:
    """요청은 코드에서 만들고 해시는 파일에서 낸다. 둘이 다르면 무엇을 보냈는지 알 수 없으므로 멈춘다."""
    lines = (REQUESTS / "types-v1" / "requests.jsonl").read_text(encoding="utf-8").splitlines()
    if [json.loads(line)["testId"] for line in lines] != [eval_v1.test_id(item) for item in types_v1.build_items()]:
        sys.exit("types-v1/requests.jsonl이 지금 값과 다르다. just reqset으로 다시 만든다.")


def rules_of(out: Path) -> dict[str, list[Row]]:
    """관측 기록에서 쓰지 않을 요청과 예측이 틀린 요청. 기록이 없는 요청이 있으면 멈춘다."""
    excluded, differs = [], []
    for name in SPLIT_OF:
        seen = base.judgements(out / "observe" / name / "audit.jsonl")
        chosen = {eval_v1.test_id(item): item for item in items(name)}
        if seen.keys() != chosen.keys():
            sys.exit(f"{name}: 관측 기록이 보낼 요청과 맞지 않는다. 쓰지 않을 요청을 고를 수 없다.")
        for test_id, item in chosen.items():
            hit = [rule for rule in seen[test_id][1] if rule != METHOD_RULE]
            predicted = sorted(types_v1.predicted(item))
            if any(rule.startswith(HOLDOUT_RULES) for rule in hit):
                excluded.append({"testId": test_id, "set": name, "rules": hit})
            if hit != predicted:
                differs.append({"testId": test_id, "set": name, "predicted": predicted, "observed": hit})
    return {"excluded": excluded, "differs": differs}


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    check_written()
    # base의 함수들은 자기 모듈의 이 이름들을 읽는다.
    vars(base).update(SETS=SETS, items=items, environment=environment)
    base.main()  # 어긋난 요청이 있거나 전 기록과 다르면 여기서 멈춘다. 그때는 rules.json을 남기지 않는다.
    found = rules_of(Path(sys.argv[1]))
    base.sender.write_json(Path(sys.argv[1]) / "rules.json", found)
    print(f"쓰지 않을 요청(932) {len(found['excluded'])}건, 예측과 다른 요청 {len(found['differs'])}건")


if __name__ == "__main__":
    main()
