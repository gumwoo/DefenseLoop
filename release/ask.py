"""같은 사건을 모델마다 묻고, 채점기가 읽는 결과와 환경 기록을 남긴다. 순서와 이유는 docs/design/model-release.md.

저장소 루트에서 실행. MODEL_URL(/v1까지)과 MODEL_API_KEY로 모델 서버를 정한다. <회차>는 inputs/와 results/가 있는 폴더.
  uv run --project services/agent python release/ask.py prepare <회차>
  uv run --project services/agent python release/ask.py check <모델>...
  uv run --project services/agent python release/ask.py ask <회차> <분할> <모델> [--ids 1] [--no-documents]
  uv run --project services/agent python release/ask.py ask <회차> external <모델> --ids 1 --outside <저장소 밖의 폴더>

외부 시험 세트(external)의 입력과 답에는 공격 값이 있어 저장소 밖의 폴더에 둔다. 입력은 release/external.py가 만든다.
prepare만 Docker(PostgreSQL)와 Ollama(bge-m3)가 필요하다. 어느 명령도 정답을 읽지 않는다.
"""

import argparse
import hashlib
import json
import os
import random
import subprocess
import sys
import urllib.request
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "services/agent"
LOCAL = ROOT / "experiments/run-agent-v1-local"
sys.path[:0] = [str(LOCAL), str(AGENT / "tests")]

from defenseloop_agent.analysis import analyze, messages, prompt_version, response_schema  # noqa: E402
from defenseloop_agent.generated.analysis_request import AnalysisRequest  # noqa: E402
from defenseloop_agent.generated.analysis_result import AnalysisResult  # noqa: E402
from defenseloop_agent.knowledge import load  # noqa: E402
from defenseloop_agent.model import HttpModel, NoAnswer  # noqa: E402
from defenseloop_agent.search import SOURCE  # noqa: E402
from pydantic import ValidationError  # noqa: E402
from run import answered, prepare, question, rows, summary, unanswered, write  # noqa: E402

Row = dict[str, Any]

ONCE = ("test", "holdout")  # 모델마다 한 번만 묻는 분할(eval/dataset-size.md)
SETS = (1, 2, 3)  # 검증 사건의 ID를 새로 뽑는 수. 운영과 같은 모양의 ID다. ONCE는 첫째로만 묻는다
GOLDEN_SPLITS = ("validation", *ONCE)
SHADOW = "shadow"
EXTERNAL = "external"  # 외부 시험 세트. 한 번만 묻지만 게이트의 조건이 아니라서 ONCE에 넣지 않는다
PINNED = ROOT / "eval/external-v1/inputs.json"  # 외부 시험 세트에 문서를 붙인 입력의 해시와 문서의 버전
SAMPLE = LOCAL / "inputs/validation.jsonl"
# 이 값이 달라도 같은 조건으로 본다. 모델은 비교하려는 것이고, 나머지는 잰 때마다 다르다.
MAY_DIFFER = ("model", "served", "date", "commit", "startedAt", "startSeconds", "driver", "calls")
PER_SPLIT = ("split", "ids", "inputsSha256")  # 같은 회차 안에서도 분할마다 다른 것


def results(folder: Path, split: str, model: str, ids: int | None = None, documents: bool = True) -> Path:
    parts = [split, model.replace("/", "--"), f"ids-{ids}" if ids is not None else "", "" if documents else "no-rag"]
    return folder / "results" / "-".join(filter(None, parts))


def served(url: str, key: str | None) -> dict[str, Row]:
    """모델 서버에 올라와 있는 모델. vLLM은 어댑터의 parent에 기본 모델의 이름을 적는다."""
    request = urllib.request.Request(f"{url}/models", headers={"Authorization": f"Bearer {key}"} if key else {})
    with urllib.request.urlopen(request, timeout=30) as response:
        found = json.load(response)["data"]
    return {row["id"]: {name: row.get(name) for name in ("id", "root", "parent", "max_model_len")} for row in found}


def connected(name: str) -> tuple[HttpModel, Row]:
    model = HttpModel(os.environ["MODEL_URL"], name, os.environ.get("MODEL_API_KEY"))
    up = served(model.base_url, model.api_key)
    if name not in up:
        raise SystemExit(f"{name}이 올라와 있지 않다. 올라온 모델: {', '.join(up) or '없음'}")
    return model, up[name]


def problems(model: HttpModel, asked: AnalysisRequest) -> Iterator[str]:
    """운영과 같은 형식으로 물었을 때 이상한 점."""
    try:
        answer = analyze(model, asked)
        # 지시문만 따른 답과 서버가 형식을 강제한 답은 겉으로 같다. 자료에 없는 값만 고르게 해서 가른다.
        narrowed = response_schema(asked.model_copy(update={"templates": ["schema-probe"]}))
        forced = model.answer(messages(asked), narrowed)
    except NoAnswer as error:
        yield f"답하지 않음({error})"
        return
    if answer.model != model.model:
        yield f"다른 이름으로 답함({answer.model})"
    if answer.finish_reason != "stop":
        yield f"끝까지 답하지 않음({answer.finish_reason})"
    if not valid(answer.text):
        yield "답이 계약에 맞지 않음"
    if '"schema-probe"' not in forced.text:
        yield "서버가 답의 형식을 강제하지 않음"


def valid(text: str) -> bool:
    try:
        AnalysisResult.model_validate_json(text)
    except ValidationError:
        return False
    return True


def check(names: Iterable[str]) -> None:
    """모델마다 검증 사건 하나를 묻는다. 비교를 시작하기 전과, 에이전트가 쓰는 모델을 바꾸기 전에 쓴다."""
    asked = question(AnalysisRequest.model_validate(next(rows(SAMPLE))), True, None).asked
    failed = False
    for name in names:
        found = list(problems(connected(name)[0], asked))
        failed |= bool(found)
        print("실패" if found else "통과", name, *found, flush=True)
    if failed:
        raise SystemExit(1)


def environment(
    folder: Path, split: str, inputs: Path, knowledge: str, model: HttpModel, up: Row, ids: int | None, documents: bool
) -> Row:
    server = folder / "server.json"
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True)
    return {
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "commit": commit.stdout.strip(),
        "split": split,
        "ids": ids,
        "documents": documents,
        "model": model.model,
        "served": up,
        "promptVersion": prompt_version(),
        "knowledge": knowledge,
        "inputsSha256": hashlib.sha256(inputs.read_bytes()).hexdigest(),
        "temperature": 0,
        "seed": model.seed,
        "maxTokens": model.max_tokens,
        "server": json.loads(server.read_text(encoding="utf-8")) if server.exists() else None,
    }


def conditions(found: Row) -> Row:
    """두 결과를 비교하려면 같아야 하는 것."""
    server = {name: value for name, value in (found["server"] or {}).items() if name not in MAY_DIFFER}
    return {name: value for name, value in found.items() if name not in MAY_DIFFER} | {"server": server}


def round_conditions(found: Row) -> Row:
    """회차 전체에서 같아야 하는 것."""
    return {name: value for name, value in conditions(found).items() if name not in PER_SPLIT}


def recorded(path: Path) -> list[Row]:
    """받은 답. 서버가 꺼져 마지막 줄이 쓰다 만 것이면 버린다."""
    lines = path.read_text(encoding="utf-8").split("\n") if path.exists() else []
    return [json.loads(line) for line in lines[:-1]]


def add(path: Path, row: Row) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(row, ensure_ascii=False) + "\n")


def resumed(out: Path, now: Row) -> tuple[list[Row], list[Row]]:
    """도중에 멈춘 결과가 있으면 이어 간다. 끝난 것은 다시 묻지 않는다."""
    if not (out / "env.json").exists():
        write(out / "env.json", [json.dumps(now, ensure_ascii=False, indent=2)])
        return [], []
    before = json.loads((out / "env.json").read_text(encoding="utf-8"))
    if "calls" in before:
        raise SystemExit(f"{out.name}은 이미 끝났다. 다시 묻지 않는다.")
    if conditions(before) != conditions(now):
        raise SystemExit(f"{out.name}을 묻던 조건이 지금과 다르다. 섞지 않는다.")
    answers, calls = recorded(out / "results.jsonl"), recorded(out / "calls.jsonl")
    both = min(len(answers), len(calls))  # 두 파일을 쓰는 사이에 멈췄으면 하나가 한 줄 많다
    for name, kept in {"results.jsonl": answers[:both], "calls.jsonl": calls[:both]}.items():
        (out / name).write_text(
            "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in kept), encoding="utf-8", newline="\n"
        )
    return answers[:both], calls[:both]


def allowed_once(folder: Path, name: str, ids: int | None, documents: bool) -> None:
    """고정 테스트, hold-out, 외부 시험 세트는 기본 모델과, 먼저 골라 둔 후보에게만 한 번씩 묻는다."""
    if ids != SETS[0] or not documents:
        raise SystemExit(f"한 번만 묻는 세트는 문서를 붙이고 --ids {SETS[0]}로만 묻는다.")
    path = folder / "choice.json"
    if not path.exists():
        raise SystemExit("후보를 고르기 전에는 한 번만 묻는 세트를 묻지 않는다. release/gate.py choose를 먼저 돌린다.")
    choice = json.loads(path.read_text(encoding="utf-8"))
    if name not in (choice["base"], choice["chosen"]):
        raise SystemExit(f"{name}은 고른 후보({choice['chosen']})도 기본 모델도 아니다.")


def same_as_validation(folder: Path, now: Row) -> None:
    """서버나 지시문이 검증 때와 다르면 게이트가 받지 않는다. 한 번뿐인 분할을 쓰기 전에 멈춘다."""
    base = json.loads((folder / "choice.json").read_text(encoding="utf-8"))["base"]
    env = results(folder, "validation", base, SETS[0]) / "env.json"
    before = round_conditions(json.loads(env.read_text(encoding="utf-8")))
    if differ := [name for name, value in round_conditions(now).items() if value != before.get(name)]:
        raise SystemExit(f"조건이 검증 때와 다르다({', '.join(differ)}). 한 번만 묻는 세트를 묻지 않는다.")


def outside_git(folder: Path) -> None:
    if any((parent / ".git").exists() for parent in (folder.resolve(), *folder.resolve().parents)):
        raise SystemExit("공격 값이나 운영 로그가 들어가므로 저장소 밖의 폴더를 준다.")


def pinned(inputs: Path) -> Row:
    """외부 시험 세트의 입력이 저장소에 해시를 적어 둔 것인지 본다. 옮기다 잘린 파일로 한 번뿐인 시험을 쓰지 않는다."""
    outside_git(inputs)
    found: Row = json.loads(PINNED.read_text(encoding="utf-8"))
    if not inputs.exists() or hashlib.sha256(inputs.read_bytes()).hexdigest() != found["inputsSha256"]:
        raise SystemExit(f"{inputs}가 없거나 {PINNED.name}에 적은 입력이 아니다.")
    return found


def asked_before(folder: Path, name: str, out: Path) -> list[str]:
    """외부 시험 세트의 답은 회차 폴더 밖에 있다. 답을 두고 온 채 처음부터 다시 묻지 않게, 물은 모델을 회차에 적는다."""
    record = folder / EXTERNAL / "asked.txt"
    before = record.read_text(encoding="utf-8").splitlines() if record.exists() else []
    if name in before and not (out / "env.json").exists():
        raise SystemExit(f"{name}에게 이미 물었는데 그 답이 {out}에 없다. 받아 둔 답을 되돌려 놓는다.")
    return before


def ask(folder: Path, split: str, name: str, ids: int | None, documents: bool, outside: Path | None = None) -> None:
    if (split == EXTERNAL) != (outside is not None):
        raise SystemExit(f"--outside는 {EXTERNAL}을 물을 때만, 그때는 꼭 준다.")
    once = split in (*ONCE, EXTERNAL)
    if once:
        allowed_once(folder, name, ids, documents)
    home = outside or folder  # 입력과 답을 두는 곳. 회차의 서버 기록과 고른 후보는 늘 folder에 있다
    inputs = home / "inputs" / f"{split}.jsonl"
    if outside:
        knowledge = pinned(inputs)["knowledge"]
    else:
        knowledge = (folder / "inputs/snapshot.txt").read_text(encoding="utf-8").strip()
    asks = [AnalysisRequest.model_validate(row) for row in rows(inputs)]
    if split != SHADOW:
        known = {chunk.evidence_id for chunk in load(AGENT / "knowledge")}
        if old := {e.id for asked in asks for e in asked.evidence if e.source == SOURCE} - known:
            raise SystemExit(f"입력에 지금 문서에 없는 조각이 {len(old)}개 있다. prepare를 다시 돌린다.")

    model, up = connected(name)
    now = environment(folder, split, inputs, knowledge, model, up, ids, documents)
    if once:
        same_as_validation(folder, now)
    out = results(home, split, name, ids, documents)
    before = asked_before(folder, name, out) if outside else [name]
    answers, calls = resumed(out, now)
    if name not in before:  # 답을 둘 곳을 만든 뒤에 적는다. 그 사이에 멈춰도 다시 부르면 이어 간다
        write(folder / EXTERNAL / "asked.txt", [*before, name])
    pick = None if ids is None else random.Random(ids)
    questions = [question(asked, documents, pick) for asked in asks]  # 이어서 물을 때도 같은 ID가 나오게 모두 만든다
    if [row["incidentId"] for row in answers] != [q.incident for q in questions[: len(answers)]]:
        raise SystemExit(f"{out.name}의 순서가 입력과 다르다.")
    for q in questions[len(answers) :]:
        try:
            row, call = answered(model, q)
            if call["model"] != name:
                raise SystemExit(f"{name}에게 물었는데 {call['model']}이 답했다.")
        except NoAnswer as error:
            # 이 입력만 거절된 것은 그 모델의 답이다. 나머지는 서버나 설정의 문제라 답 없음으로 세지 않는다.
            if not error.refused or not any("error" not in call for call in calls):
                raise SystemExit(
                    f"{error}. 고친 뒤 같은 명령을 다시 부르면 {len(calls) + 1}번째부터 묻는다."
                ) from error
            row, call = unanswered(q, error)
        calls.append(call)
        add(out / "results.jsonl", row)
        add(out / "calls.jsonl", call)
        print(out.name, f"{len(calls)}/{len(questions)}", call.get("error") or f"{call['seconds']}초", flush=True)
    done = json.loads((out / "env.json").read_text(encoding="utf-8")) | {"calls": summary(calls)}
    write(out / "env.json", [json.dumps(done, ensure_ascii=False, indent=2)])


def main() -> None:
    parser = argparse.ArgumentParser(description="같은 사건을 모델마다 묻는다")
    commands = parser.add_subparsers(dest="command", required=True)
    preparing = commands.add_parser("prepare", help="정답 세트의 사건에 문서를 찾아 붙인다")
    preparing.add_argument("folder", type=Path)
    preparing.add_argument("--splits", nargs="+", choices=GOLDEN_SPLITS, default=GOLDEN_SPLITS)
    checking = commands.add_parser("check", help="모델마다 한 번 묻고 답의 이름과 형식을 본다")
    checking.add_argument("models", nargs="+")
    asking = commands.add_parser("ask", help="한 분할의 사건을 모두 묻는다")
    asking.add_argument("folder", type=Path)
    asking.add_argument("split", choices=(*GOLDEN_SPLITS, SHADOW, EXTERNAL))
    asking.add_argument("model")
    asking.add_argument("--ids", type=int, help="사건 ID와 로그 ID를 이 수로 새로 뽑는다")
    asking.add_argument("--no-documents", action="store_true", help="검색한 문서를 빼고 묻는다")
    asking.add_argument("--outside", type=Path, help=f"{EXTERNAL}의 입력과 답을 두는 저장소 밖의 폴더")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.folder / "inputs", args.splits)
    elif args.command == "check":
        check(args.models)
    else:
        ask(args.folder, args.split, args.model, args.ids, not args.no_documents, args.outside)


if __name__ == "__main__":
    main()
