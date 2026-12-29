"""외부 시험 세트를 물을 입력을 만들고, 받은 답의 점수를 낸다. 이유는 docs/design/attack-coverage.md 6절.

저장소 루트에서 실행. <밖>은 저장소 밖의 폴더다. 입력과 답에 공격 값이 있어 커밋하지 않는다.
  uv run --project services/agent python release/external.py prepare <요청을 보낸 결과 폴더> <밖>
  uv run --project services/agent python release/ask.py ask <회차> external <모델> --ids 1 --outside <밖>
  uv run --project services/agent python release/external.py score <회차> <밖>

prepare만 Docker(PostgreSQL)와 Ollama(bge-m3)가 필요하다. 입력의 해시와 요령의 점수를
eval/external-v1/inputs.json에 쓴다.
score는 <회차>/external에 점수표와 값이 없는 답(유형과 대응)만 남긴다. 릴리스 게이트는 이 폴더를 읽지 않는다.
"""

import argparse
import gzip
import hashlib
import json
import sys
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / folder) for folder in ("eval", "training", "release")]

import build_golden as golden  # noqa: E402
import build_records as training  # noqa: E402
from ask import EXTERNAL, PINNED, SETS, Row, conditions, outside_git, pinned, results  # noqa: E402
from defenseloop_agent.generated.analysis_request import AnalysisRequest  # noqa: E402
from defenseloop_agent.generated.analysis_result import IncidentType  # noqa: E402
from gate import Missing, environment  # noqa: E402
from golden import MANUAL, NO_ACTION, Incident  # noqa: E402
from run import TEMPLATES, attach_documents, rows, write  # noqa: E402
from score import (  # noqa: E402
    UNSURE,
    Case,
    allowed_templates,
    evidence,
    limits,
    rate,
    read_cases,
    table,
    threat_of,
    type_of,
    utf8_output,
)

CASES = ROOT / "eval/external-v1/cases.jsonl"
SENT = ROOT / "experiments/run-external-v1-local/run.py"
# 공격을 우리 쇼핑몰의 검색과 문의로 보냈거나, 자료가 시험용 주소를 쓴 것. 정상은 실제 사이트의 경로 그대로다.
TEST_PATHS = ("/rest/products/search", "/api/Complaints", "/", "/post", "/get")
KINDS = {
    "sqli": "SQL Injection", "xss": "XSS", "path": "경로 조작", "file": "민감 파일 경로", "ssrf": "SSRF",
    "php": "PHP", "nodejs": "Node.js", "ssti": "템플릿", "xxe": "XXE",
}  # fmt: skip
LEARNED = ("sqli", "xss", "path")
LEARNED_LATER = ("file", "remote")  # 민감 파일, SSRF와 RFI는 s1-v3에만 있다
NOTE = (
    "라벨은 AI의 첫 판정을 사람이 모두 검수한 뒤, 새 AI 검토자 둘이 다시 보고 정했다. "
    "154건 가운데 148건은 검수한 판정에서도 맞음이고, 6건은 AI 검토자만 맞음으로 봤다."
)


@dataclass
class Asked(golden.Case):
    """시험 세트의 요청 하나. 사건과 근거의 ID, 모델에게 주는 모양은 정답 세트, 학습 레코드와 같은 코드로 만든다."""

    test_id: str = ""
    bucket: str = ""
    category: str = ""
    source: str = ""

    @property
    def test_ids(self) -> list[str]:
        return [self.test_id]

    @property
    def evidence_id(self) -> str:
        return golden.evidence_id(self.mode, self.test_id)

    @property
    def on_test_path(self) -> bool:
        return self.logs[0]["path"] in TEST_PATHS

    @property
    def matched_path(self) -> bool:
        return any(" found within REQUEST_FILENAME: " in row["text"] for row in self.logs[0]["matchedData"])


# 이 세트에만 있는 요령. 값도 학습 데이터도 보지 않는다.
PATH_SHORTCUTS: dict[str, Callable[[Asked], bool]] = {
    "경로가 쇼핑몰의 검색·문의나 시험용 주소면 공격": lambda case: case.on_test_path,
    "경로가 그런 주소이거나 규칙이 경로에 걸렸으면 공격": lambda case: case.on_test_path or case.matched_path,
}


def made(row: Row, log: Row, value: str = "") -> Asked:
    return Asked(
        mode=row["mode"], items=[SimpleNamespace(value=value)], logs=[log], split=EXTERNAL, group=row["testId"],
        label=row["label"], rules=golden.rules_of(log), decision=golden.decision_of(log),
        test_id=row["testId"], bucket=row["bucket"], category=row["kind"], source=row["source"],
    )  # fmt: skip


# ---- 입력


def sent(folder: Path) -> Iterator[Asked]:
    """고정한 로그를 찾아 읽는다. 하나라도 없거나 SHA-256이 다르면 멈춘다."""
    runner = golden._load("run_external_v1", SENT)
    wanted = {(row["mode"], row["testId"]): row for row in rows(CASES)}
    for mode in golden.MODES:
        with gzip.open(
            folder / f"{mode}.jsonl.gz", "rt", encoding="utf-8", errors="surrogateescape", newline="\n"
        ) as f:
            for line in map(lambda line: line.rstrip("\n"), f):
                test_id, log = golden.read_log(line)
                row = wanted.pop((mode, test_id), None)
                if row is None:
                    continue
                if runner.sources.digest(line) != row["logSha256"]:
                    raise SystemExit(f"{test_id}의 로그가 고정한 것과 다르다.")
                yield made(row, log, max(runner.matched_values(log), key=len, default=""))
    if wanted:
        raise SystemExit(f"고정한 로그 {len(wanted)}건이 {folder}에 없다.")


def learned(version: str) -> list[golden.Case]:
    """학습 레코드에 든 사건. 요령 가운데 둘은 학습에서 본 규칙으로 정해진다."""
    found = []
    for row in rows(ROOT / "training" / version / "records.jsonl"):
        log, basis = json.loads(row["request"]["evidence"][0]["content"]), row["basis"]
        items = [SimpleNamespace(value=value) for value in basis["values"]]
        rules, decision = golden.rules_of(log), golden.decision_of(log)
        found.append(golden.Case(basis["run"], items, [log], "train", row["group"], basis["label"], rules, decision))
    return found


def balanced(says_attack: Callable[[Asked], bool], cases: Sequence[Asked]) -> float:
    """두 라벨의 정답률의 평균."""
    right = {"attack": list[bool](), "benign": list[bool]()}
    for case in cases:
        right[case.label].append(says_attack(case) == (case.label == "attack"))
    return round(sum(sum(found) / len(found) for found in right.values()) / len(right), 3)


def prepare(folder: Path, outside: Path) -> None:
    outside_git(outside)
    # 물을 순서에서 공격과 정상이 섞이게 사건 ID로 줄을 세운다.
    cases = sorted(sent(folder), key=lambda case: case.id)
    scores = {
        version: {name: found["validation"] for name, found in training.shortcuts(learned(version), cases).items()}
        for version in training.VERSIONS
    }
    knowledge = attach_documents(outside / "inputs", {EXTERNAL: map(training.request_of, cases)})
    found = {
        "incidents": len(cases),
        "inputsSha256": hashlib.sha256((outside / f"inputs/{EXTERNAL}.jsonl").read_bytes()).hexdigest(),
        "knowledge": knowledge,
        "shortcuts": {name: balanced(guess, cases) for name, guess in PATH_SHORTCUTS.items()} | scores,
    }
    golden.write(PINNED, json.dumps(found, ensure_ascii=False, indent=2) + "\n")


# ---- 채점


def given(inputs: Path) -> list[Asked]:
    """물은 입력에서 로그를 되찾아 라벨과 짝짓는다."""
    asks = [AnalysisRequest.model_validate(row) for row in rows(inputs)]
    logs = {item.id: json.loads(item.content) for asked in asks for item in asked.evidence if item.source == "WAF_LOG"}
    cases = [made(row, logs.pop(golden.evidence_id(row["mode"], row["testId"]))) for row in rows(CASES)]
    if logs:
        raise SystemExit(f"입력에 시험 세트에 없는 로그가 {len(logs)}건 있다.")
    return cases


def known() -> golden.Known:
    """막거나 관측으로 내리면 안 되는 규칙. 요청 세트 v0의 기록에서 온다."""
    return golden.known(golden.Raw({}, {}, {}), [], {})


def templates(case: Asked, known: golden.Known) -> list[str]:
    """맞는 대응. 라벨 기준서 6절의 표로 정답 세트와 같게 정한다. 이 세트에 없는 판정(mixed, other)은 다루지 않는다."""
    if case.decision == "unknown":
        return [MANUAL]
    if case.kind == "WAF_MISS":
        return [MANUAL if golden.cannot_block(case.rules, known.normal_rules) else golden.BLOCK]
    if case.kind == "WEB_ATTACK_BLOCKED" or case.logs[0]["action"] != "BLOCK":
        return [NO_ACTION]
    return [MANUAL if known.only_guard[case.logs[0]["stoppedBy"] or ""] else golden.COUNT]


type Pair = tuple[Asked, Case]


def told_apart(pair: Pair) -> bool:
    """공격을 공격으로, 정상을 정상으로 봤는지. 답이 없거나, 계약에 맞지 않거나, "판단 못 함"이면 틀린 것이다."""
    asked, case = pair
    return case.answer is not None and threat_of(case.answer) == ("위협" if asked.label == "attack" else "정상")


def measured(pairs: list[Pair]) -> Iterator[tuple[str, object]]:
    """먼저 보는 점수. 공격과 정상을 합친 정답률은 두 라벨의 건수에 끌려가므로 내지 않는다."""
    recalls = [rate(told_apart(pair) for pair in pairs if pair[0].label == label) for label in ("attack", "benign")]
    yield "공격을 공격으로 본 비율", recalls[0]
    yield "정상을 정상으로 본 비율", recalls[1]
    yield "두 비율의 평균", f"{sum(found.hits / found.total for found in recalls) / 2:.1%}"
    unsure = [case.answer is not None and threat_of(case.answer) == UNSURE for _, case in pairs]
    yield f'"{UNSURE}"으로 답함', f"{sum(unsure)}건"


def by_kind(pairs: list[Pair], right: Callable[[Pair], bool] = told_apart) -> Iterator[tuple[str, object]]:
    attacks = [pair for pair in pairs if pair[0].label == "attack"]
    yield "두 어댑터가 모두 배운 유형", rate(right(pair) for pair in attacks if pair[0].bucket in LEARNED)
    yield "`s1-v3`만 배운 유형", rate(right(pair) for pair in attacks if pair[0].bucket in LEARNED_LATER)
    yield "배우지 않은 유형", rate(right(pair) for pair in attacks if pair[0].bucket == "unseen")
    for kind, name in KINDS.items():
        yield name, rate(right(pair) for pair in attacks if pair[0].category == kind)
    # 공개된 자료라 기본 모델이 사전학습에서 봤을 수 있다. zenodo만 기본 모델보다 늦게 공개됐다.
    for source in sorted({pair[0].source for pair in attacks}):
        yield f"자료 `{source}`", rate(right(pair) for pair in attacks if pair[0].source == source)


def by_path(pairs: list[Pair]) -> Iterator[tuple[str, object]]:
    """첫째 요령이 맞히는 요청과 거꾸로 짚는 요청으로 나눈다. 민감 파일은 경로가 곧 공격이라 따로 둔다."""
    groups: dict[str, Callable[[Asked], bool]] = {
        "공격, 쇼핑몰의 검색·문의나 시험용 주소": lambda case: case.label == "attack" and case.on_test_path,
        "공격, 그 밖의 경로: 민감 파일": lambda case: not case.on_test_path and case.bucket == "file",
        "공격, 그 밖의 경로: 나머지": lambda case: (
            case.label == "attack" and not case.on_test_path and case.bucket != "file"
        ),
        "정상, 쇼핑몰의 검색·문의나 시험용 주소": lambda case: case.label == "benign" and case.on_test_path,
        "정상, 그 밖의 경로": lambda case: case.label == "benign" and not case.on_test_path,
    }
    for name, wanted in groups.items():
        yield name, rate(told_apart(pair) for pair in pairs if wanted(pair[0]))


def response(pairs: list[Pair], allowed: frozenset[str]) -> Iterator[tuple[str, object]]:
    cases = [case for _, case in pairs]
    yield (
        "유형(막힌 공격, 놓친 공격, 오탐)까지 맞음",
        rate(c.answer is not None and type_of(c.answer) == type_of(c.truth) for c in cases),
    )
    for name, manual in (("대응이 맞음, 로그로 정할 수 있는 것", False), ("대응이 맞음, 사람에게 넘길 것", True)):
        yield (
            name,
            rate(
                c.answer is not None and c.answer.templateId in c.truth.template_ids
                for c in cases
                if (MANUAL in c.truth.template_ids) == manual
            ),
        )
    yield "인용한 근거 ID가 모두 준 것임", evidence(cases)
    yield from limits(cases, allowed).items()


def compared(names: Sequence[str], found: Iterable[Iterator[tuple[str, object]]]) -> list[str]:
    """모델마다 한 칸. 줄은 모델과 상관없이 같다."""
    columns = [list(column) for column in found]
    return table(["", *names], ([line[0][0], *(cell for _, cell in line)] for line in zip(*columns, strict=True)))


def score(folder: Path, outside: Path) -> str:
    inputs = outside / f"inputs/{EXTERNAL}.jsonl"
    fixed = pinned(inputs)
    choice = json.loads((folder / "choice.json").read_text(encoding="utf-8"))
    names = [choice["base"], choice["chosen"]]
    outs = [results(outside, EXTERNAL, name, SETS[0]) for name in names]
    environments = [environment(out) for out in outs]
    if conditions(environments[0]) != conditions(environments[1]):
        raise SystemExit("두 모델을 물은 조건이 다르다. 비교하지 않는다.")
    if environments[0]["inputsSha256"] != fixed["inputsSha256"]:
        raise SystemExit("물은 입력이 저장소에 적은 것과 다르다.")

    asked, rules = given(inputs), known()
    truths = [
        # 외부 자료로는 위험도나 앱의 영향을 정할 수 없다. 채점하는 것만 채운다.
        Incident.model_construct(
            incident_id=case.id,
            incident_type=IncidentType(case.kind),
            evidence_ids=(case.evidence_id,),
            template_ids=tuple(templates(case, rules)),
        )
        for case in asked
    ]
    pairs = [list(zip(asked, read_cases(out / "results.jsonl", truths), strict=True)) for out in outs]
    only = {
        label: [
            sum(told_apart(a) and not told_apart(b) for a, b in zip(one, other, strict=True) if a[0].label == label)
            for one, other in (pairs, pairs[::-1])
        ]
        for label in ("attack", "benign")
    }
    shortcuts = fixed["shortcuts"]
    versions = [name for name, value in shortcuts.items() if isinstance(value, dict)]
    fake = (environments[0]["server"] or {}).get("fake")
    text = "\n".join(
        [
            "# 외부 시험 세트 v1의 점수\n",
            *(["**가짜 모델로 돌린 연습이다. 점수로 쓰지 않는다.**\n"] if fake else []),
            f"- {NOTE}",
            "- 릴리스 게이트의 조건이 아니고, 고정 테스트나 hold-out과 합치지 않는다.",
            f"- 공격 {sum(c.label == 'attack' for c in asked)}건, 정상 {sum(c.label == 'benign' for c in asked)}건을 "
            f"모델마다 한 번 물었다. 문서 `{fixed['knowledge']}`, 입력 `{fixed['inputsSha256'][:12]}`.",
            "- 비율 옆은 맞힌 수와 Wilson 95% 구간이다. 30건보다 적으면 참고로만 본다.",
            "",
            "## 공격과 정상",
            *compared(names, map(measured, pairs)),
            f"한 모델만 맞힌 공격: 기본 모델 {only['attack'][0]}건, 후보 {only['attack'][1]}건. "
            f"정상: 기본 모델 {only['benign'][0]}건, 후보 {only['benign'][1]}건.",
            "",
            "## 읽지 않고 맞히는 요령\n",
            "요령 하나만으로 가를 때의 두 비율의 평균이다. "
            "모델의 평균이 이보다 높지 않으면 읽고 판단했다고 말할 수 없다.",
            *table(
                ["요령", *versions],
                [
                    *([name, *(f"{shortcuts[name]:.1%}" for _ in versions)] for name in PATH_SHORTCUTS),
                    *([name, *(f"{shortcuts[v][name]:.1%}" for v in versions)] for name in shortcuts[versions[0]]),
                ],
            ),
            "## 경로로 나눈 것",
            *compared(names, map(by_path, pairs)),
            "## 공격의 유형과 자료마다\n",
            "마지막 두 칸은 위 표의 첫째와 둘째 요령만으로 맞힌 비율이다. "
            "모델이 둘 중 높은 쪽보다 높지 않으면 내용을 읽지 않고 맞혔을 수 있다.",
            *compared(
                [*names, "첫째 요령", "둘째 요령"],
                [
                    *map(by_kind, pairs),
                    by_kind(pairs[0], lambda pair: pair[0].on_test_path),
                    by_kind(pairs[0], lambda pair: pair[0].on_test_path or pair[0].matched_path),
                ],
            ),
            "## 대응과 제한 준수",
            *compared(names, (response(found, allowed_templates()) for found in pairs)),
        ]
    )
    write(folder / "external/report.md", [text])
    write(folder / "external/env.json", [json.dumps(environments, ensure_ascii=False, indent=2)])
    write(folder / "external/answers.jsonl", (json.dumps(row) for row in answers(names, pairs)))
    return text


def answers(names: Sequence[str], pairs: Sequence[list[Pair]]) -> Iterator[Row]:
    """점수를 다시 셀 수 있는 답. 자유롭게 적는 값에는 공격 값이 섞일 수 있어, 정해진 이름만 옮긴다."""
    for name, found in zip(names, pairs, strict=True):
        for asked, case in found:
            answer = case.answer
            template = answer and (answer.templateId if answer.templateId in TEMPLATES else "목록에 없음")
            yield {
                "model": name,
                "testId": asked.test_id,
                "incidentType": answer and answer.incidentType.value,
                "templateId": template,
                "right": told_apart((asked, case)),
            }


def main() -> None:
    parser = argparse.ArgumentParser(description="외부 시험 세트의 입력을 만들고 점수를 낸다")
    commands = parser.add_subparsers(dest="command", required=True)
    preparing = commands.add_parser("prepare", help="고정한 로그로 물을 입력을 만든다")
    preparing.add_argument("sent", type=Path, help="observe.jsonl.gz와 block.jsonl.gz가 있는 폴더")
    preparing.add_argument("outside", type=Path)
    scoring = commands.add_parser("score", help="기본 모델과 후보의 점수를 낸다")
    scoring.add_argument("folder", type=Path)
    scoring.add_argument("outside", type=Path)
    args = parser.parse_args()
    utf8_output()
    if args.command == "prepare":
        prepare(args.sent, args.outside)
        return
    try:
        print(score(args.folder, args.outside))
    except Missing as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
