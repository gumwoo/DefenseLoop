"""재학습한 어댑터에 묻고 판정한다. 무엇을 묻고 어떻게 판정하는지는 README.md의 "재는 방법"과 "판정 기준"에 있다.

저장소 루트에서 실행.
  uv run --project services/agent python experiments/run-retrain-gpu/retrain.py prepare
  uv run --project services/agent python experiments/run-retrain-gpu/retrain.py epochs <버전> <학습 폴더>
  uv run --project services/agent python experiments/run-retrain-gpu/retrain.py ask <버전>
  uv run --project services/agent python experiments/run-retrain-gpu/retrain.py judge <버전>

prepare는 PC에서 한 번 돌려 결과를 커밋한다. Docker(PostgreSQL)와 Ollama(bge-m3)가 필요하다.
epochs와 ask는 GPU 서버에서 retrain.sh가 부른다. epochs는 학습 폴더가 설계대로 학습한 것인지 보고 serve.py에 줄
<버전>=<어댑터 폴더>를 한 줄씩 적는다. ask는 MODEL_URL(/v1까지)과 MODEL_API_KEY를 쓰고, 멈췄으면 이어서 묻는다.
judge는 모델을 부르지 않는다. 고정 테스트, hold-out, 외부 시험 세트는 묻지 않는다. 정답 세트는 기존 절차
(score.load_split)로 읽어 validation만 쓴다.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROBE = ROOT / "experiments/probe-attack-or-benign"
sys.path[:0] = [str(PROBE), str(ROOT / "training"), str(ROOT / "experiments/run-agent-v1-local")]

import bf16  # noqa: E402
import build_golden  # noqa: E402
import build_records as training  # noqa: E402
import pairs_v1  # noqa: E402
import tally  # noqa: E402
import types_v1  # noqa: E402
from ask import rows  # noqa: E402  # experiments/probe-attack-or-benign/ask.py
from defenseloop_agent.analysis import prompt_version  # noqa: E402
from defenseloop_agent.model import HttpModel  # noqa: E402
from golden import Incident  # noqa: E402
from run import attach_documents, write  # noqa: E402
from score import load_split, read_answer, read_cases  # noqa: E402

Row = dict[str, Any]
A4A5 = ROOT / "experiments/run-a4-a5-gpu"  # 8단계 비교. 검증 입력과 기본 모델, 앞의 두 어댑터의 답이 있다
BEFORE = "s1-v3"  # validation set과 학습한 레코드 517건을 정한 학습
OLD_CHANCES = PROBE / f"results/bf16/chance-{BEFORE}.jsonl"  # 지금 s1-v3 어댑터의 답(388건 맞음)
EPOCHS = 6
TIMES = (1, 2, 3)  # 검증 사건의 ID를 새로 뽑는 수. 8단계와 같다
BENIGN = "WAF_FALSE_POSITIVE"
PUT_XSS = ("content", frozenset({"911100", "941120"}))  # 2번의 추가 조건에서 빼는 묶음. 검증 공격 사건 5건이다
MISSED_AT_MOST, BENIGN_AT_LEAST, OUTSIDE_BELOW = 8, 53, 10
SAME_ANSWER = bf16.SAME_ANSWER  # 처음 56건에서 끝까지 쓴 답과 확률이 이만큼은 같아야 확률로 판정한다
NEW_SETS = {"types-v1": (types_v1, training.TYPES_RAW), "pairs-v1": (pairs_v1, training.PAIRS_RAW)}
AGAINST_BEFORE = {1: "나아짐", 0: "알 수 없음", -1: "나빠짐"}
# 8단계 검증과 같아야 하는 조건. 모델, 날짜, 어댑터를 올리는 인자는 회차마다 다르다.
SAME_AS_COMPARED = ("promptVersion", "knowledge", "inputsSha256", "documents", "temperature", "seed", "maxTokens")


def read(path: Path) -> Row:
    found: Row = json.loads(path.read_text(encoding="utf-8"))
    return found


def save(path: Path, value: Row) -> None:
    write(path, [json.dumps(value, ensure_ascii=False, indent=2)])


def sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


# ---- 입력(PC)


def new_cases() -> list[tuple[str, build_golden.Case]]:
    """새 유형 세트와 빠진 짝 세트의 검증 분할에서 나온 사건. 세트마다 따로 묶는다. 라벨은 사람이 확정했다."""
    found = []
    for name, (module, raw) in NEW_SETS.items():
        items = [item for item in module.build_items() if item.split == "validation"]
        logs = {mode: build_golden.read_logs(raw / mode / f"{name}-validation") for mode in build_golden.MODES}
        raw_logs = build_golden.Raw(logs, {}, {})
        found += [(name, case) for case in build_golden.cases_of(raw_logs, items, defaultdict(str))]
    return found


def prepare(home: Path = HERE) -> None:
    """8단계의 검증 입력을 그대로 옮기고, 새 검증 요청에 같은 방법으로 문서를 붙인다."""
    (home / "inputs").mkdir(parents=True, exist_ok=True)
    for name in ("validation.jsonl", "snapshot.txt"):
        shutil.copyfile(A4A5 / "inputs" / name, home / "inputs" / name)
    cases = new_cases()
    asks = {"validation": [training.request_of(case) for _, case in cases]}
    if (
        attach_documents(home / "new-requests/inputs", asks)
        != (home / "inputs/snapshot.txt").read_text("utf-8").strip()
    ):
        raise SystemExit("문서의 버전이 8단계의 검증 입력과 다르다. 같은 문서로 물어야 비교할 수 있다.")
    keys = (
        {"incidentId": case.id, "set": name, "label": case.label, "wafDecision": case.decision}
        | {"rules": ",".join(case.rules), "testIds": case.test_ids}
        for name, case in cases
    )
    write(home / "new-requests/key.jsonl", (json.dumps(key, ensure_ascii=False) for key in keys))


# ---- 학습 폴더(서버)


def weights(folder: Path) -> str:
    if not (folder / "adapter_config.json").is_file() or not (folder / "adapter_model.safetensors").is_file():
        raise SystemExit(f"{folder}에 어댑터가 없다.")
    return sha256(folder / "adapter_model.safetensors")


def held_groups(result: Row) -> list[str]:
    return sorted(group["group"] for group in result["data"]["validation"])


def trained(version: str, run: Path) -> Row:
    """학습 폴더가 이번 설계대로 학습한 것인지 보고, epoch마다의 어댑터와 고른 어댑터를 적는다."""
    found = read(run / "result.json")["train"]
    before = read(ROOT / f"experiments/run-lora-gpu/results/full-{BEFORE}-result.json")["train"]
    held = set(held_groups(before))
    expected = sum(row["group"] not in held for row in rows(ROOT / "training" / version / "records.jsonl"))
    checkpoints = sorted((run / "trainer").glob("checkpoint-*"), key=lambda path: int(path.name.rpartition("-")[2]))
    checks = {
        f"{EPOCHS} epoch로 학습한 것이 아니다": found["settings"]["epochs"] == EPOCHS,
        f"{version}으로 학습한 것이 아니다": found["data"]["version"] == version,
        f"validation set이 {BEFORE}를 학습할 때와 다르다": held_groups(found) == held_groups(before),
        f"학습한 레코드가 {expected}건이 아니다": found["trainedRecords"] == expected,
        f"validation loss가 {EPOCHS + 1}개가 아니다": len(found["validationLosses"]) == EPOCHS + 1,
        f"epoch마다의 어댑터가 {EPOCHS}개가 아니다": len(checkpoints) == EPOCHS,
    }
    if problems := [problem for problem, passed in checks.items() if not passed]:
        raise SystemExit(f"{run.name}: {', '.join(problems)}")
    losses = found["validationLosses"]
    best = min(range(1, EPOCHS + 1), key=lambda epoch: losses[epoch])  # 학습이 고른 것과 같다(처음 나온 가장 낮은 값)
    epochs = [
        {"epoch": n, "folder": str(path), "sha256": weights(path), "validationLoss": losses[n]}
        for n, path in enumerate(checkpoints, 1)
    ]
    chosen = {"epoch": best, "folder": str(run / "adapter"), "sha256": weights(run / "adapter")}
    return {
        "run": run.name,
        "version": version,
        "recordsSha256": found["data"]["sha256"],
        "trainedRecords": found["trainedRecords"],
        "validationLosses": losses,
        "epochs": epochs,
        "chosen": chosen | {"sameAsEpoch": chosen["sha256"] == epochs[best - 1]["sha256"]},
    }


def epochs(version: str, run: Path, home: Path = HERE) -> list[str]:
    """serve.py에 줄 <버전>=<폴더>. 고른 어댑터가 먼저이고, 가중치가 같은 폴더는 한 번만 준다."""
    found = trained(version, run)
    save(home / "results" / version / "run.json", found)
    folders = {found["chosen"]["sha256"]: found["chosen"]["folder"]}
    for epoch in found["epochs"]:
        folders.setdefault(epoch["sha256"], epoch["folder"])
    return [f"{version}={folder}" for folder in folders.values()]


# ---- 묻기(서버)


def base_flags(server: Row) -> list[str]:
    """어댑터를 올리는 인자를 뺀 것. serve.py는 그 인자를 끝에 붙인다."""
    flags: list[str] = server["flags"]
    return flags[: flags.index("--enable-lora")] if "--enable-lora" in flags else flags


def served(home: Path, run: Row) -> dict[str, str]:
    """서버가 8단계와 같은 이미지와 인자로 떴고 이 학습의 어댑터를 모두 올렸는지 본다. 가중치의 해시마다 이름을 준다."""
    server, compared = read(home / "server.json"), read(A4A5 / "server.json")
    differ = [name for name in ("vllmImage", "revision") if server[name] != compared[name]]
    differ += ["flags"] if base_flags(server) != base_flags(compared) else []
    if differ:
        raise SystemExit(f"서버가 8단계 비교 때와 다르다: {', '.join(differ)}")
    names = {adapter["sha256"]: adapter["name"] for adapter in server["adapters"]}
    if missing := {run["chosen"]["sha256"], *(epoch["sha256"] for epoch in run["epochs"])} - names.keys():
        raise SystemExit(f"이 학습의 어댑터 가운데 {len(missing)}개가 서버에 없다.")
    return names


def conditions(version: str, run: Row, server: Row) -> Row:
    """도중에 멈췄다가 이어 물을 때 같아야 하는 것."""
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True)
    files = [
        ROOT / "training" / name / f"{part}.jsonl"
        for name in sorted({BEFORE, version})
        for part in ("records", "documents")
    ]
    return {
        "commit": commit.stdout.strip(),
        "promptVersion": prompt_version(),
        "run": run["run"],
        "asked": {f"{path.parent.name}/{path.name}": sha256(path) for path in files},
        "server": {name: server[name] for name in ("fake", "gpu", "vllmImage", "flags", "revision", "adapters")},
    }


def added(version: str) -> list[Row]:
    """빠진 짝 세트에서 더해 학습한 레코드. 앞 버전에 있던 것은 뺀다."""
    before = {record["incidentId"] for record in bf16.learned(BEFORE)}
    return [record for record in bf16.learned(version, held_from=BEFORE) if record["incidentId"] not in before]


def release(folder: Path, name: str, ids: int) -> None:
    """8단계와 같은 방법(release/ask.py)으로 끝까지 답하게 한다. 끝까지 물은 것은 건너뛴다."""
    if finished(folder, name, ids):
        return
    command = [sys.executable, str(ROOT / "release/ask.py"), "ask", str(folder), "validation", name, "--ids", str(ids)]
    if code := subprocess.run(command, cwd=ROOT).returncode:
        raise SystemExit(code)


def finished(folder: Path, name: str, ids: int) -> bool:
    env = folder / "results" / f"validation-{name}-ids-{ids}" / "env.json"
    return env.exists() and "calls" in read(env)


def ask(version: str, home: Path = HERE) -> None:
    """중요한 것부터 묻는다. 서버가 도중에 꺼져도 판정에 필요한 것이 먼저 남는다."""
    out = home / "results" / version
    run = read(out / "run.json")
    names = served(home, run)
    now = conditions(version, run, read(home / "server.json"))
    if (out / "env.json").exists() and read(out / "env.json") != now:
        raise SystemExit("묻던 조건이 지금과 다르다. 섞지 않는다.")
    save(out / "env.json", now)

    def model(name: str) -> HttpModel:
        return HttpModel(os.environ["MODEL_URL"], name, os.environ["MODEL_API_KEY"])

    def chance(name: str) -> Callable[[Row], Row]:
        return lambda record: bf16.chance(model(name), record)

    chosen = names[run["chosen"]["sha256"]]
    first, rest = bf16.ordered()
    path = out / f"chance-{chosen}.jsonl"
    bf16.each(path, first, chance(chosen))
    if (strange := sum(row["elsewhere"] > 0.5 for row in bf16.recorded(path)[: len(first)])) >= bf16.STRANGE:
        print(f"처음 {len(first)}건 가운데 {strange}건이 두 토큰이 아닌 답이다. 재는 방법이 틀렸다.")
        raise SystemExit(bf16.STRANGE)
    bf16.each(path, rest, chance(chosen))
    for ids in TIMES:
        release(home, chosen, ids)
    bf16.each(out / f"whole-{chosen}.jsonl", first, lambda record: bf16.whole(model(chosen), record))
    for epoch in run["epochs"]:
        bf16.each(out / f"chance-{names[epoch['sha256']]}.jsonl", first + rest, chance(names[epoch["sha256"]]))
    if version != BEFORE:
        more = added(version)
        for name in dict.fromkeys([chosen, *(names[epoch["sha256"]] for epoch in run["epochs"])]):
            bf16.each(out / f"added-{name}.jsonl", more, chance(name))
    shutil.copyfile(home / "server.json", home / "new-requests/server.json")
    release(home / "new-requests", chosen, TIMES[0])


# ---- 판정


def answers(path: Path) -> dict[str, Row]:
    return {row["incidentId"]: row for row in rows(path)} if path.exists() else {}


def scored(path: Path) -> dict[str, float]:
    return {id_: bf16.right(row) for id_, row in answers(path).items()}


def compared(records: Sequence[Row], ours: dict[str, float], theirs: dict[str, float], sides: dict[int, str]) -> Row:
    found: Row = bf16.compared(records, ours, theirs)
    return found | {"result": sides[found["side"]]}


def whole_answers(out: Path, chosen: str, said: dict[str, Row]) -> Row:
    """처음 56건에서 끝까지 쓴 답이 확률과 같은 쪽인지. 다 묻고 같아야 확률로 판정한다(bf16.py와 같다)."""
    kinds = {id_: read_answer(row["output"]) for id_, row in answers(out / f"whole-{chosen}.jsonl").items()}
    attack = {id_: None if kind is None else kind.incidentType.value != BENIGN for id_, kind in kinds.items()}
    same = sum(bf16.right({"attack": a, "lean": said[id_]["lean"]}) for id_, a in attack.items() if a is not None)
    first = len(rows(bf16.FIRST))
    return {
        "records": len(kinds),
        "of": first,
        "sameAsChance": same,
        "chanceStandsForAnswer": len(kinds) == first and same >= SAME_ANSWER,
    }


def learned_part(out: Path, run: Row, names: dict[str, str]) -> Row:
    """학습한 레코드 517건. 고른 어댑터로 두 질문을 판정하고, epoch마다 맞힌 수를 적는다."""
    records, chosen = bf16.learned(BEFORE), names[run["chosen"]["sha256"]]
    said = answers(out / f"chance-{chosen}.jsonl")
    found: Row = {"records": len(records), "asked": len(said)}
    if len(said) < len(records):
        return found
    ours = scored(out / f"chance-{chosen}.jsonl")
    old = {row["incidentId"]: bf16.right(row) for row in rows(OLD_CHANCES)}
    by_epoch = {}
    for epoch in run["epochs"]:
        right = scored(out / f"chance-{names[epoch['sha256']]}.jsonl")
        by_epoch[str(epoch["epoch"])] = sum(right.values()) if len(right) == len(records) else None
    return found | {
        "chosen": bf16.counted(records, ours),
        "before": bf16.counted(records, old),
        "byBundle": bf16.counted(records, bf16.by_bundle(records)),
        "ties": sum(row["lean"] == 0 for row in said.values()),
        "strange": sum(row["elsewhere"] > 0.5 for row in said.values()),
        "againstBefore": compared(records, ours, old, AGAINST_BEFORE),
        "againstBundle": compared(records, ours, bf16.by_bundle(records), bf16.LEARNED),
        "wholeAnswers": whole_answers(out, chosen, said),
        "byEpoch": by_epoch,
    }


def added_part(version: str, out: Path, run: Row, names: dict[str, str]) -> Row:
    """2번에 더해 학습한 레코드. 참고로만 적는다. 묶음은 그 버전의 학습한 레코드 전부로 외운다."""
    more = added(version)
    bundle = bf16.by_bundle(bf16.learned(version, held_from=BEFORE))
    found: Row = {"records": len(more), "byBundle": bf16.counted(more, bundle), "byEpoch": {}}
    for epoch in [{"epoch": "chosen", "sha256": run["chosen"]["sha256"]}, *run["epochs"]]:
        right = scored(out / f"added-{names[epoch['sha256']]}.jsonl")
        if len(right) == len(more):
            found["byEpoch"][str(epoch["epoch"])] = bf16.counted(more, right)
    return found


def bundle_of(truth: Incident) -> tuple[str, frozenset[str]]:
    facts = dict(truth.findings)
    return facts["wafDecision"], frozenset(facts["matchedRule"].split(","))


def attack_said(folder: Path, name: str, truths: list[Incident]) -> dict[str, list[bool | None]] | None:
    """세 번 물은 답이 공격이라고 했는지. 답이 없으면 None이다. 세 번을 다 묻지 못했으면 None을 준다."""
    found: dict[str, list[bool | None]] = defaultdict(list)
    for ids in TIMES:
        if not finished(folder, name, ids):
            return None
        for case in read_cases(folder / "results" / f"validation-{name}-ids-{ids}/results.jsonl", truths):
            found[case.truth.incident_id].append(
                None if case.answer is None else case.answer.incidentType.value != BENIGN
            )
    return found


def tallied(truths: Iterable[Incident], said: dict[str, list[bool | None]]) -> Row:
    """놓친 공격과 맞힌 정상의 수. 답이 없으면 놓친 것이고 맞히지 못한 것이다."""
    attack = [t for t in truths if t.incident_type.value != BENIGN]
    benign = [t for t in truths if t.incident_type.value == BENIGN]
    outside = [t for t in attack if bundle_of(t) != PUT_XSS]

    def missed(some: Sequence[Incident]) -> int:
        return sum(answer is not True for t in some for answer in said[t.incident_id])

    return {
        "missedAttacks": missed(attack),
        "attacks": len(TIMES) * len(attack),
        "rightBenign": sum(answer is False for t in benign for answer in said[t.incident_id]),
        "benign": len(TIMES) * len(benign),
        "missedOutsidePut": missed(outside),
        "attacksOutsidePut": len(TIMES) * len(outside),
        "noAnswer": sum(answer is None for answers in said.values() for answer in answers),
    }


def validation_part(home: Path, chosen: str) -> Row:
    """검증 88건을 세 번씩. 기본 모델과 앞의 두 어댑터는 8단계에서 받은 답을 다시 센다."""
    truths = load_split(ROOT / "eval/golden-v1/main", "validation").incidents
    said = attack_said(home, chosen, truths)
    if said is None:
        return {"asked": False}
    now = read(home / "results" / f"validation-{chosen}-ids-{TIMES[0]}/env.json")
    before = read(A4A5 / "results" / f"validation-{tally.MODELS['base']}-ids-{TIMES[0]}/env.json")
    differ = [name for name in SAME_AS_COMPARED if now[name] != before[name]]
    differ += [name for name in ("vllmImage", "revision") if now["server"][name] != before["server"][name]]
    differ += ["flags"] if base_flags(now["server"]) != base_flags(before["server"]) else []
    differ += ["fake"] if now["server"]["fake"] != before["server"]["fake"] else []  # 가짜 서버로 연습한 답
    counts = {}
    for model, name in tally.MODELS.items():
        if (before_said := attack_said(A4A5, name, truths)) is None:
            raise SystemExit(f"8단계에서 {model}에게 물은 답이 없다.")
        counts[model] = tallied(truths, before_said)
    return {"asked": True, "differFromCompared": differ, "counts": counts | {"new": tallied(truths, said)}}


def new_requests_part(home: Path, chosen: str) -> Row:
    """새 검증 요청. 참고로만 적는다. 세트, WAF 판정, 라벨마다 맞힌 수다."""
    folder = home / "new-requests"
    if not finished(folder, chosen, TIMES[0]):
        return {"asked": False}
    said = {
        row["incidentId"]: None
        if (kind := read_answer(row["output"] or "")) is None
        else kind.incidentType.value != BENIGN
        for row in rows(folder / "results" / f"validation-{chosen}-ids-{TIMES[0]}/results.jsonl")
    }
    cells: dict[str, Counter[bool]] = defaultdict(Counter)
    for key in rows(folder / "key.jsonl"):
        cell = f"{key['set']}, {key['wafDecision']}, {key['label']}"
        cells[cell][said[key["incidentId"]] is (key["label"] == "attack")] += 1
    return {
        "asked": True,
        "incidents": len(said),
        "noAnswer": sum(a is None for a in said.values()),
        "right": {cell: f"{n[True]}/{n.total()}" for cell, n in sorted(cells.items())},
    }


def verdict(version: str, found: Row) -> Row:
    """README의 판정 기준. 다 묻지 못했거나 재는 조건이 어긋나면 판정하지 않는다."""
    learned, validation = found["learned"], found["validation"]
    done = "againstBefore" in learned and validation["asked"]
    if not done or learned["wholeAnswers"]["records"] < learned["wholeAnswers"]["of"]:
        return {"result": "다 묻지 못했다. 판정하지 않는다."}
    problems = []
    if learned["strange"] > 0.05 * learned["records"]:
        problems.append("두 토큰이 아닌 답이 5%를 넘는다")
    if not learned["wholeAnswers"]["chanceStandsForAnswer"]:
        problems.append("끝까지 쓴 답과 확률이 같은 쪽인지 확인하지 못했다")
    if validation["differFromCompared"]:
        problems.append(f"검증을 8단계와 다른 조건으로 물었다({', '.join(validation['differFromCompared'])})")
    if problems:
        return {"result": "판정하지 않는다.", "problems": problems}
    new = validation["counts"]["new"]
    candidate = new["missedAttacks"] <= MISSED_AT_MOST and new["rightBenign"] >= BENIGN_AT_LEAST
    if version != BEFORE:
        candidate = candidate and new["missedOutsidePut"] < OUTSIDE_BELOW
    after = "후보다. 채택은 아니다. 새 시험 세트로 릴리스 게이트를 다시 거친다." if candidate else "후보가 아니다."
    if version == BEFORE:
        improved = learned["againstBefore"]["side"] == 1
        after += (
            " 1번이 나아졌으니 2번을 학습한다." if improved else " 1번이 나아지지 않았다. 2번을 학습하기 전에 멈춘다."
        )
    return {
        "improved": learned["againstBefore"]["result"],
        "learned": learned["againstBundle"]["result"],
        "candidate": candidate,
        "result": after,
    }


def judge(version: str, home: Path = HERE) -> Row:
    out = home / "results" / version
    run = read(out / "run.json")
    names = {adapter["sha256"]: adapter["name"] for adapter in read(out / "env.json")["server"]["adapters"]}
    chosen = names[run["chosen"]["sha256"]]
    found: Row = {
        "version": version,
        "chosen": {"name": chosen, "epoch": run["chosen"]["epoch"]},
        "validationLosses": run["validationLosses"],
        "learned": learned_part(out, run, names),
    }
    if version != BEFORE:
        found["added"] = added_part(version, out, run, names)
    found["validation"] = validation_part(home, chosen)
    found["newRequests"] = new_requests_part(home, chosen)
    found["verdict"] = verdict(version, found)
    save(out / "verdict.json", found)
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("prepare", "epochs", "ask", "judge"))
    parser.add_argument("version", nargs="?", choices=(BEFORE, "s1-v4"))
    parser.add_argument("run", type=Path, nargs="?", help="epochs에만 준다. 서버의 학습 폴더")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    if args.what == "prepare":
        prepare()
    elif args.version is None or (args.what == "epochs") != (args.run is not None):
        parser.error("쓰는 법은 파일 앞에 있다.")
    elif args.what == "epochs":
        print("\n".join(epochs(args.version, args.run)))
    elif args.what == "ask":
        ask(args.version)
    else:
        print(json.dumps(judge(args.version), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
