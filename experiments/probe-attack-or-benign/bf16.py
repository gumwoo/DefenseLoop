"""줄이지 않은 모델(bf16)에 학습한 레코드를 다시 묻는다.

방법과 판정 기준은 README.md의 "줄이지 않은 모델에 다시 묻기"에 있다.

저장소 루트에서 실행. GPU 서버에서는 bf16.sh가 부른다. <폴더>에는 release/serve.py가 만든 server.json이 있어야 한다.
ask는 MODEL_URL(/v1까지)과 MODEL_API_KEY를 쓰고, 멈췄으면 이어서 묻는다. judge는 모델을 부르지 않는다.
four-bit는 PC에서 같은 레코드를 4비트 모델에 묻는다. 서버와 환경 변수는 ask.py와 같다.
  uv run --project services/agent python experiments/probe-attack-or-benign/bf16.py four-bit
  uv run --project services/agent python experiments/probe-attack-or-benign/bf16.py ask <폴더>
  uv run --project services/agent python experiments/probe-attack-or-benign/bf16.py judge <폴더>
"""

import argparse
import hashlib
import json
import math
import os
import random
import subprocess
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from pathlib import Path
from statistics import quantiles
from typing import Any

from ask import HERE, ROOT, beginning, chances, lean, rows
from defenseloop_agent.analysis import analyze, messages, prompt_version
from defenseloop_agent.generated.analysis_request import AnalysisRequest
from defenseloop_agent.model import HttpModel

FIRST = HERE / "results/trained-s1-v3.jsonl"  # 4비트로 먼저 물은 56건. bf16에도 이것부터 묻는다
FOUR_BIT = HERE / "results/four-bit-s1-v3.jsonl"
COMPARED = ROOT / "experiments/run-a4-a5-gpu/server.json"
MAIN, OTHER = "s1-v3", "s1-v2"
SAME_ANSWER = 51  # 끝까지 쓴 답과 이만큼은 같아야 확률이 실제 답을 대신한다고 본다
STRANGE = 3  # 처음 56건에서 두 토큰이 아닌 답이 이만큼이면 멈춘다. 멈출 때의 종료 코드이기도 하다
SEED, RESAMPLES = 20261230, 10_000
Row = dict[str, Any]

sys.path.insert(0, str(ROOT / "eval"))
from score import read_answer  # noqa: E402


def learned(version: str, held_from: str | None = None) -> list[Row]:
    """실제로 학습한 레코드 가운데 공격과 정상이 넷째 항목에서 갈리는 것.

    held_from을 주면 그 버전의 학습에서 떼어 둔 validation 그룹을 뺀다. 재학습은 s1-v3와 같은 그룹을 뗀다.
    """
    folder = ROOT / "training" / version
    result = ROOT / f"experiments/run-lora-gpu/results/full-{held_from or version}-result.json"
    run = json.loads(result.read_text("utf-8"))["train"]
    held = {group["group"] for group in run["data"]["validation"]}
    documents = {row["id"]: row for row in rows(folder / "documents.jsonl")}
    found = []
    for row in rows(folder / "records.jsonl"):
        facts = {finding["field"]: finding["value"] for finding in row["answer"]["findings"]}
        if row["group"] in held or facts["wafDecision"] not in ("matched", "content"):
            continue
        evidence = [documents[id_] for id_ in row["documentIds"]] + row["request"]["evidence"]
        found.append(
            {
                "incidentId": row["answer"]["incidentId"],
                "attack": row["basis"]["label"] == "attack",
                "group": row["group"],
                "wafDecision": facts["wafDecision"],
                "rules": facts["matchedRule"],
                "asked": row["request"] | {"evidence": evidence},
            }
        )
    return found


def recorded(path: Path) -> list[Row]:
    """받은 답. 서버가 꺼져 마지막 줄이 쓰다 만 것이면 버리고 파일도 맞춘다."""
    if not path.exists():
        return []
    whole = path.read_text(encoding="utf-8").rpartition("\n")[0]
    path.write_text(whole + "\n" if whole else "", encoding="utf-8", newline="\n")
    return rows(path)


def chance(model: HttpModel, record: Row) -> Row:
    """정답을 갈리는 곳 바로 앞까지 적어 주고 다음 토큰의 확률을 받는다. 4비트 때와 같은 글이다."""
    said = messages(AnalysisRequest.model_validate(record["asked"]))
    given = beginning(record["asked"], record["rules"], record["wafDecision"])
    body = {
        "model": model.model,
        "messages": [*said, {"role": "assistant", "content": given}],
        "add_generation_prompt": False,
        "continue_final_message": True,
        "temperature": 0,
        "max_tokens": 1,
        "logprobs": True,
        "top_logprobs": 20,
    }
    request = urllib.request.Request(
        f"{model.base_url}/chat/completions",
        json.dumps(body).encode(),
        {"Content-Type": "application/json", "Authorization": f"Bearer {model.api_key}"},
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        answer = json.load(response)
    if answer["model"] != model.model:
        raise SystemExit(f"{model.model}이 아닌 모델이 답했다.")
    found = answer["choices"][0]["logprobs"]["content"][0]["top_logprobs"]
    attack, benign = chances(found, record["wafDecision"])
    return {
        "lean": math.log(attack or 1e-9) - math.log(benign or 1e-9),
        "elsewhere": round(1 - attack - benign, 4),
        "top": [[one["token"], round(one["logprob"], 4)] for one in found],
    }


def whole(model: HttpModel, record: Row) -> Row:
    """운영처럼 답을 끝까지 쓰게 한다."""
    answer = analyze(model, AnalysisRequest.model_validate(record["asked"]))
    if answer.model != model.model:
        raise SystemExit(f"{model.model}이 아닌 모델이 답했다.")
    return {"finishReason": answer.finish_reason, "output": answer.text}


def each(path: Path, records: Sequence[Row], how: Callable[[Row], Row]) -> None:
    """한 건씩 묻고 바로 적는다. 이미 받은 것은 건너뛴다."""
    done = {row["incidentId"] for row in recorded(path)}
    for record in records:
        if record["incidentId"] in done:
            continue
        started = time.perf_counter()
        said = how(record)
        kept = {name: record[name] for name in ("incidentId", "attack", "group", "wafDecision", "rules")}
        line = kept | said | {"seconds": round(time.perf_counter() - started, 2)}
        with path.open("a", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(line, ensure_ascii=False) + "\n")
        done.add(record["incidentId"])
        print(path.stem, f"{len(done)}건", f"{line['seconds']}초", flush=True)


def ordered() -> tuple[list[Row], list[Row]]:
    """s1-v3로 학습한 레코드. 4비트로 먼저 물은 56건과 나머지."""
    records = {record["incidentId"]: record for record in learned(MAIN)}
    first = [records.pop(row["incidentId"]) for row in rows(FIRST)]
    return first, list(records.values())


def four_bit() -> None:
    first, rest = ordered()
    each(FOUR_BIT, first + rest, lambda r: {"lean": lean(r["asked"], r["rules"], r["wafDecision"], MAIN)})


def conditions(server: Row) -> Row:
    """도중에 멈췄다가 이어 물을 때 같아야 하는 것."""
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True)
    files = [
        ROOT / "training" / version / name for version in (MAIN, OTHER) for name in ("records.jsonl", "documents.jsonl")
    ]
    return {
        "commit": commit.stdout.strip(),
        "promptVersion": prompt_version(),
        "asked": {f"{path.parent.name}/{path.name}": hashlib.sha256(path.read_bytes()).hexdigest() for path in files},
        "server": {name: server[name] for name in ("fake", "gpu", "vllmImage", "flags", "revision", "adapters")},
    }


def ask(folder: Path) -> None:
    server = json.loads((folder / "server.json").read_text(encoding="utf-8"))
    compared = json.loads(COMPARED.read_text(encoding="utf-8"))
    if differ := [name for name in ("vllmImage", "flags", "revision", "adapters") if server[name] != compared[name]]:
        raise SystemExit(f"서버가 비교 때와 다르다: {', '.join(differ)}")
    names = {adapter["version"]: adapter["name"] for adapter in server["adapters"]}
    now, env = conditions(server), folder / "env.json"
    if env.exists() and json.loads(env.read_text(encoding="utf-8")) != now:
        raise SystemExit("묻던 조건이 지금과 다르다. 섞지 않는다.")
    env.write_text(json.dumps(now, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    first, rest = ordered()
    main, other = (
        HttpModel(os.environ["MODEL_URL"], names[version], os.environ["MODEL_API_KEY"]) for version in (MAIN, OTHER)
    )
    path = folder / f"chance-{MAIN}.jsonl"
    each(path, first, lambda record: chance(main, record))
    if (strange := sum(row["elsewhere"] > 0.5 for row in recorded(path)[: len(first)])) >= STRANGE:
        print(f"처음 {len(first)}건 가운데 {strange}건이 두 토큰이 아닌 답이다. 재는 방법이 틀렸다.")
        raise SystemExit(STRANGE)
    each(folder / f"whole-{MAIN}.jsonl", first, lambda record: whole(main, record))
    each(path, rest, lambda record: chance(main, record))
    each(folder / f"chance-{OTHER}.jsonl", learned(OTHER), lambda record: chance(other, record))


def by_bundle(records: Sequence[Row]) -> dict[str, float]:
    """판정과 규칙 묶음마다 많은 쪽 라벨로 답할 때 맞히는지. 수가 같으면 반만 맞힌 것으로 센다."""

    def bundle(record: Row) -> tuple[str, frozenset[str]]:
        return record["wafDecision"], frozenset(record["rules"].split(","))

    seen: dict[tuple[str, frozenset[str]], Counter[bool]] = defaultdict(Counter)
    for record in records:
        seen[bundle(record)][record["attack"]] += 1
    found = {}
    for record in records:
        same = seen[bundle(record)]
        found[record["incidentId"]] = (
            0.5 if same[True] == same[False] else float(same[record["attack"]] > same[not record["attack"]])
        )
    return found


def right(row: Row) -> float:
    """맞혔으면 1. 두 확률이 같으면 어느 쪽도 아니라 반만 맞힌 것으로 센다."""
    return 0.5 if row["lean"] == 0 else float((row["lean"] > 0) == row["attack"])


def compared(records: Sequence[Row], ours: dict[str, float], theirs: dict[str, float]) -> Row:
    """맞힌 비율의 차이와 95% 구간. 요청 그룹을 통째로 다시 뽑는다."""
    groups: dict[str, list[float]] = defaultdict(list)
    for record in records:
        groups[record["group"]].append(ours[record["incidentId"]] - theirs[record["incidentId"]])
    totals = [(sum(some), len(some)) for some in groups.values()]

    def difference(some: Sequence[tuple[float, int]]) -> float:
        return sum(d for d, _ in some) / sum(n for _, n in some)

    draw = random.Random(SEED)
    drawn = [difference(draw.choices(totals, k=len(totals))) for _ in range(RESAMPLES)]
    edges = quantiles(drawn, n=40, method="inclusive")
    low, high = edges[0], edges[-1]
    return {
        "groups": len(groups),
        "difference": round(difference(totals), 4),
        "interval": [round(low, 4), round(high, 4)],
        "side": 1 if low > 0 else -1 if high < 0 else 0,
    }


def counted(records: Sequence[Row], said: dict[str, float]) -> Row:
    cells: dict[str, list[float]] = defaultdict(list)
    for record in records:
        name = f"{'통과함' if record['wafDecision'] == 'matched' else '막힘'}, {'공격' if record['attack'] else '정상'}"
        cells[name].append(said[record["incidentId"]])
    return {"right": sum(said[record["incidentId"]] for record in records)} | {
        name: f"{sum(some):g}/{len(some)}" for name, some in sorted(cells.items())
    }


LEARNED = {1: "배움", 0: "알 수 없음", -1: "덜 배움"}
SHRUNK = {1: "나빠짐", 0: "확인하지 못함", -1: "4비트가 더 나음"}
VERDICTS = {
    (1, 1): "4비트로 줄인 탓이다",
    (1, 0): "덜 배운 것은 아니다. 4비트에서 나빠졌는지는 확인하지 못했다",
    (0, 1): "4비트로 줄이면서 나빠졌다. 덜 배웠는지는 가릴 수 없다",
    (0, 0): "가릴 수 없다",
    (-1, 1): "덜 배웠고, 4비트로 줄이면서 더 나빠졌다",
    (-1, 0): "덜 배운 것이다. 4비트에서 나빠졌는지는 확인하지 못했다",
}


def judge(folder: Path) -> None:
    found: Row = {"verdict": "판정하지 않는다"}
    sides = []
    for version in (MAIN, OTHER):
        records = learned(version)
        said = {row["incidentId"]: row for row in recorded(folder / f"chance-{version}.jsonl")}
        found[version] = {"records": len(records), "asked": len(said)}
        if len(said) < len(records):
            continue
        strange = sum(row["elsewhere"] > 0.5 for row in said.values())
        ours, line = {id_: right(row) for id_, row in said.items()}, by_bundle(records)
        learning = compared(records, ours, line)
        found[version] |= {
            "bf16": counted(records, ours),
            "byBundle": counted(records, line),
            "ties": sum(row["lean"] == 0 for row in said.values()),
            "strange": strange,
            "learned": learning | {"result": LEARNED[learning["side"]]},
        }
        four = {row["incidentId"]: right(row) for row in recorded(FOUR_BIT)}
        if version == MAIN and len(four) == len(records):
            shrinking = compared(records, ours, four)
            found[version] |= {
                "fourBit": counted(records, four),
                "shrunk": shrinking | {"result": SHRUNK[shrinking["side"]]},
            }
            if strange <= 0.05 * len(records):
                sides = [learning["side"], shrinking["side"]]
    if sides:
        found["verdict"] = VERDICTS.get((sides[0], sides[1]), "판정하지 않는다")

    said = {row["incidentId"]: row for row in recorded(folder / f"chance-{MAIN}.jsonl")}
    answers = [row for row in recorded(folder / f"whole-{MAIN}.jsonl") if row["incidentId"] in said]
    if answers:
        kinds = [read_answer(row["output"]) for row in answers]
        attack = [None if kind is None else kind.incidentType.value != "WAF_FALSE_POSITIVE" for kind in kinds]
        same = sum(
            right({"attack": a, "lean": said[row["incidentId"]]["lean"]})
            for a, row in zip(attack, answers, strict=True)
            if a is not None
        )
        found["wholeAnswers"] = {
            "records": len(answers),
            "right": sum(a == row["attack"] for a, row in zip(attack, answers, strict=True)),
            "sameAsChance": same,
            "chanceStandsForAnswer": len(answers) == len(rows(FIRST)) and same >= SAME_ANSWER,
        }
    if found["verdict"] in VERDICTS.values() and not found.get("wholeAnswers", {}).get("chanceStandsForAnswer"):
        found["verdict"] += " (두 토큰의 확률에서만 맞다. 끝까지 쓴 답도 그런지는 확인하지 못했다)"
    text = json.dumps(found, ensure_ascii=False, indent=2) + "\n"
    (folder / "verdict.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("four-bit", "ask", "judge"))
    parser.add_argument("folder", type=Path, nargs="?")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    if args.what == "four-bit":
        four_bit()
    elif args.folder is None:
        parser.error("폴더를 적는다")
    else:
        {"ask": ask, "judge": judge}[args.what](args.folder)


if __name__ == "__main__":
    main()
