"""빠진 짝을 채울 요청을 바깥과 끊긴 Docker 네트워크의 Coraza로 보내고 원자료를 남긴다.

  eval-train           평가용 세트 v1의 학습 분할. 전에 보낸 기록과 모델이 볼 로그가 같은지 본다
  pairs-v1-train       빠진 짝 세트의 학습 분할
  pairs-v1-validation  빠진 짝 세트의 검증 분할

모든 규칙이 기록만 하는 관측과 내용 규칙이 막는 차단으로 한 번씩 보낸다. Coraza 설정과 보내는 방법은
run-external-v1-local의 것을 그대로 쓴다. 앱 자리에는 무엇을 받든 200으로 답하는 서버를 둔다. 정답은 WAF 로그만
쓰므로 앱의 응답이 필요 없다(ADR-008). 떠 있는 kind에는 보내지 않고 이미지는 내려받지 않는다.

다 보낸 뒤 rules.json에 두 가지를 적는다. PUT이면 걸리는 규칙(911100)은 두 곳에 적지 않는다.

  excluded  관측에서 명령 주입 규칙(932)에 하나라도 걸린 요청. 관측과 차단의 기록을 모두 쓰지 않는다(ADR-016)
  differs   걸린 규칙이 생성기에 적은 것과 다른 요청

어긋난 요청이 있거나 전 기록과 다르면 rules.json을 남기지 않는다. 그 폴더의 기록은 쓰지 않는다.
저장소 루트에서 실행: uv run --project services/agent python experiments/run-pairs-v1-local/run.py <빈 결과 폴더>
"""

import hashlib
import importlib.util
import json
import platform
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[2]
REQUESTS = ROOT / "waf" / "requests"
BEFORE = ROOT / "experiments" / "run-eval-v1-local" / "results"
NETWORK, CORAZA, SENDER = "dl-run-pairs-v1", "dl-run-pairs-v1-coraza", "dl-run-pairs-v1-sender"
SPLIT_OF = {"pairs-v1-train": "train", "pairs-v1-validation": "validation"}
SETS = ("eval-train", *SPLIT_OF)
MODES = ("observe", "block")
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


external = load("run_external_v1", ROOT / "experiments" / "run-external-v1-local" / "run.py")
base, golden, eval_v1, docker = external.base, external.golden, external.eval_v1, external.docker
load("pairs_v1_values", REQUESTS / "pairs_v1_values.py")  # pairs_v1이 import한다.
pairs_v1 = load("pairs_v1", REQUESTS / "pairs_v1.py")


class Request(NamedTuple):
    id: str
    method: str
    uri: str
    body: str
    headers: dict[str, str]


# 보내는 함수들은 자기 모듈의 이 이름들을 읽는다.
vars(external).update(NETWORK=NETWORK, CORAZA=CORAZA, SENDER=SENDER, headers_of=lambda request: request.headers)
vars(base).update(CORAZA=CORAZA)


def items(name: str) -> list[Any]:
    """시험 ID 순서. 배치 순서로 적으면 로그의 시각으로 라벨을 알 수 있다. 이름이 SETS에 없으면 멈춘다."""
    split = {"eval-train": "train", **SPLIT_OF}[name]
    built = eval_v1.build_items() if name == "eval-train" else pairs_v1.build_items()
    return sorted((item for item in built if item.split == split), key=eval_v1.test_id)


def request_of(item: Any) -> Request:
    spec = eval_v1.to_test(1, item)["stages"][0]["input"]
    return Request(eval_v1.test_id(item), spec["method"], spec["uri"], spec.get("data", ""), spec["headers"])


def check_written() -> None:
    """요청은 코드에서 만들고 해시는 파일에서 낸다. 둘이 다르면 무엇을 보냈는지 알 수 없으므로 멈춘다."""
    lines = (REQUESTS / "pairs-v1" / "requests.jsonl").read_text(encoding="utf-8").splitlines()
    if [json.loads(line)["testId"] for line in lines] != [eval_v1.test_id(item) for item in pairs_v1.build_items()]:
        sys.exit("pairs-v1/requests.jsonl이 지금 값과 다르다. just reqset으로 다시 만든다.")


def wrong_of(mode: str, status: dict[str, str], logs: Row, observed: Row, blocking: list[str]) -> list[Row]:
    """로그가 하나가 아니거나 막힌 것이 정책과 맞지 않는 요청. 관측에서 로그가 없던 요청은 차단에서도 어긋난 것이다."""
    wrong: list[Row] = []
    for test_id, code in status.items():
        mine = logs.get(test_id, [])
        if len(mine) != 1 or code == "none":
            wrong.append({"testId": test_id, "reason": "로그가 하나가 아니거나 답이 없다"})
            continue
        interrupted, rules, _ = base.judged(mine[0])
        seen = observed.get(test_id, [])
        expected = mode == "block" and bool(seen and base.judged(seen[0])[1] & set(blocking))
        if interrupted != expected or not seen:
            wrong.append({"testId": test_id, "reason": "막힌 것이 정책과 맞지 않는다", "rules": sorted(rules)})
    return wrong


def measure(requests: list[Request]) -> tuple[dict[str, dict[str, str]], dict[str, Row], Row]:
    """관측과 차단의 응답 코드, 로그, 환경."""
    statuses: dict[str, dict[str, str]] = {}
    logs: dict[str, Row] = {}
    docker("network", "create", "--internal", NETWORK)
    try:
        with tempfile.TemporaryDirectory() as folder:
            coraza = external.Coraza(Path(folder))
            statuses["observe"] = external.send(requests, "")
            logs["observe"] = coraza.take(statuses["observe"])
            blocking = base.content_rules()
            policy = "".join(f'SecRuleUpdateActionById {rule} "deny,status:403"\n' for rule in blocking)
            (Path(folder) / "defenseloop.conf").write_text(policy, encoding="utf-8", newline="\n")
            statuses["block"] = external.send(requests, policy)
            logs["block"] = coraza.take(statuses["block"])
    finally:
        docker("rm", "-f", SENDER, CORAZA, check=False)
        docker("network", "rm", NETWORK, check=False)
    return statuses, logs, {"coraza": coraza.image, "blockingRules": blocking}


def seen_by_model(path: Path) -> dict[str, Row]:
    """시험 ID → 모델이 볼 로그. 보낸 시각만 뺀다."""
    found = dict(golden.read_log(line) for line in path.read_text(encoding="utf-8").splitlines())
    return {
        test_id: {key: value for key, value in log.items() if key != "occurredAt"} for test_id, log in found.items()
    }


def without_text(log: Row | None) -> Row | None:
    """걸린 규칙과 판정만. 한 규칙이 여러 칸에 걸리면 Coraza가 어느 칸을 적을지는 실행마다 다르다."""
    return log and {**log, "matchedData": [row["ruleId"] for row in log["matchedData"]]}


def compare(out: Path) -> Row:
    """전에 보낸 학습 분할의 기록과 모델이 볼 로그가 같은지. 걸린 자리의 글만 다른 것은 따로 적는다."""
    result = {}
    for mode in MODES:
        before = seen_by_model(BEFORE / mode / "train" / "audit.jsonl")
        after = seen_by_model(out / mode / "eval-train" / "audit.jsonl")
        changed: list[Row] = [
            {"testId": id_, "before": before.get(id_), "after": after.get(id_)}
            for id_ in sorted(before.keys() | after.keys())
            if before.get(id_) != after.get(id_)
        ]
        differs = [row for row in changed if without_text(row["before"]) != without_text(row["after"])]
        text_only = [row for row in changed if row not in differs]
        result[mode] = {"before": len(before), "after": len(after), "differs": differs, "textOnly": text_only}
        print(
            f"{mode}: 전 기록 {len(before)}건, 이번 {len(after)}건, 막힘이나 걸린 규칙이 다른 것 {len(differs)}건, "
            f"걸린 자리의 글만 다른 것 {len(text_only)}건"
        )
    return result


def rules_of(out: Path) -> dict[str, list[Row]]:
    """관측 기록에서 쓰지 않을 요청과 적어 둔 규칙이 틀린 요청. 기록이 없는 요청이 있으면 멈춘다."""
    excluded, differs, predicted = [], [], pairs_v1.predicted()
    for name in SPLIT_OF:
        seen = seen_by_model(out / "observe" / name / "audit.jsonl")
        if seen.keys() != {eval_v1.test_id(item) for item in items(name)}:
            sys.exit(f"{name}: 관측 기록이 보낼 요청과 맞지 않는다. 쓰지 않을 요청을 고를 수 없다.")
        for test_id, log in seen.items():
            hit = [rule for rule in golden.rules_of(log) if rule != METHOD_RULE]
            if any(rule.startswith(HOLDOUT_RULES) for rule in hit):
                excluded.append({"testId": test_id, "set": name, "rules": hit})
            if hit != predicted[test_id]:
                differs.append({"testId": test_id, "set": name, "predicted": predicted[test_id], "observed": hit})
    return {"excluded": excluded, "differs": differs}


def environment(found: Row) -> Row:
    files = ("eval-v1/train/attack.yaml", "eval-v1/train/benign.yaml", "pairs-v1/requests.jsonl")
    return {
        "kind": "local-docker",
        "note": "외부와 끊긴 네트워크에서 관측과 차단으로 한 번씩. 앱 자리에는 200만 답하는 서버",
        "date": datetime.now(UTC).date().isoformat(),
        "os": platform.platform(),
        "sender": external.SENDER_IMAGE,
        "requestSetSha256": {
            file: hashlib.sha256((REQUESTS / file).read_text(encoding="utf-8").encode()).hexdigest() for file in files
        },
        **found,
    }


def prepare(out: Path) -> None:
    check_written()
    if out.exists() and any(out.iterdir()):
        sys.exit(f"결과 폴더가 비어 있지 않다. 옛 결과와 섞이지 않게 새 폴더를 준다: {out}")
    for image in (external.SENDER_IMAGE, external.settings.probe.image("deploy/overlays/local/coraza.yaml")):
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False).returncode:
            sys.exit(f"이 PC에 이미지가 없거나 Docker가 꺼져 있다: {image}")
    if left := external.remaining():
        sys.exit(f"같은 이름의 컨테이너나 네트워크가 있다. 다른 실행이 돌고 있는지 본다: {left}")


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = Path(sys.argv[1])
    prepare(out)
    requests = {name: [request_of(item) for item in items(name)] for name in SETS}
    statuses, logs, found = measure([request for name in SETS for request in requests[name]])
    broken = 0
    for mode in MODES:
        for name in SETS:
            status = {request.id: statuses[mode].get(request.id, "none") for request in requests[name]}
            wrong = wrong_of(mode, status, logs[mode], logs["observe"], found["blockingRules"])
            broken += len(wrong)
            folder = out / mode / name
            base.write_jsonl(folder / "requests.jsonl", [{"testId": i, "status": code} for i, code in status.items()])
            lines = [line for test_id in status for line in logs[mode].get(test_id, [])]
            (folder / "audit.jsonl").write_text("".join(f"{x}\n" for x in lines), encoding="utf-8", newline="\n")
            base.write_json(folder / "check.json", {"wrong": wrong})
            print(f"{mode} {name}: {len(status)}건을 보냈다. 어긋난 요청 {len(wrong)}건")
    base.write_json(out / "waf-env.json", environment(found))
    compared = compare(out)
    base.write_json(out / "compare.json", compared)
    if broken or any(row["differs"] for row in compared.values()):
        sys.exit("어긋난 요청이 있거나 전 기록과 다르다. 이유는 check.json과 compare.json에 있다.")
    rules = rules_of(out)
    base.write_json(out / "rules.json", rules)
    print(f"쓰지 않을 요청(932) {len(rules['excluded'])}건, 적어 둔 규칙과 다른 요청 {len(rules['differs'])}건")


if __name__ == "__main__":
    main()
