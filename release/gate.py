"""파인튜닝한 모델을 배포해도 되는지 판정한다. 조건의 목록과 이유는 docs/design/model-release.md에 있다.

저장소 루트에서 실행. <회차>는 release/ask.py가 결과를 남긴 폴더다.
  uv run --project services/agent python release/gate.py choose <회차>   # 검증 결과로 후보 하나를 고른다
  uv run --project services/agent python release/gate.py confirm <회차>  # 고른 후보가 규칙과 맞는지 본다
  uv run --project services/agent python release/gate.py judge <회차>    # 고른 후보를 판정한다

종료 코드: 0 통과, 1 불통과, 2 확인하지 못함. 0이 아니면 기본 모델을 유지한다.
채택 조건은 eval/scoring.md 4절이고 eval/compare.py가 계산한다. 여기서 새로 만들지 않는다.
"""

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "eval"), str(ROOT / "release")]

from ask import ONCE, SETS, conditions, results, round_conditions  # noqa: E402
from compare import ACTED, BETTER, MAIN, STRICT, WORSE, Difference, compared, measures, report  # noqa: E402
from run import rows, write  # noqa: E402
from score import Case, Split, allowed_templates, by_family, load_split, read_cases, table, utf8_output  # noqa: E402
from serve import OVERLAY, sha256  # noqa: E402

GOLDEN = ROOT / "eval/golden-v1/main"
PASS, FAIL, UNKNOWN = "통과", "불통과", "확인하지 못함"
EXIT = {PASS: 0, FAIL: 1, UNKNOWN: 2}
# 후보를 고르는 규칙. 결과를 보기 전에 정했다. PREFERRED는 공격 유형을 더 배운 버전이다.
PREFERRED, OTHER = "s1-v3", "s1-v2"

Found = Mapping[str, Difference | None]


@dataclass(frozen=True)
class Condition:
    name: str
    state: str
    reason: str


class Missing(Exception):
    """판정에 쓸 기록이 없다."""


def read(path: Path) -> Any:
    if not path.exists():
        raise Missing(f"{path.name}이 없다")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise Missing(f"{path.name}을 읽지 못했다") from error


def environment(out: Path) -> dict[str, Any]:
    """끝까지 물은 결과의 조건. 답과 호출 기록이 한 줄이라도 빠졌으면 판정에 쓰지 않는다."""
    if not (out / "env.json").exists():
        raise Missing(f"{out.name}을 묻지 않았다")
    found: dict[str, Any] = read(out / "env.json")
    if "calls" not in found:
        raise Missing(f"{out.name}을 끝까지 묻지 않았다")
    if out.name != results(Path(), found["split"], found["model"], found["ids"], found["documents"]).name:
        raise Missing(f"{out.name}의 기록이 폴더 이름과 다르다")
    answers, calls = (lines(out / name) for name in ("results.jsonl", "calls.jsonl"))
    asked = [row["incidentId"] for row in answers]
    if asked != [row["incidentId"] for row in calls] or len(asked) != found["calls"]["asked"]:
        raise Missing(f"{out.name}의 답과 호출 기록이 맞지 않는다")
    return found


def lines(path: Path) -> list[dict[str, Any]]:
    try:
        return list(rows(path)) if path.exists() else []
    except ValueError as error:
        raise Missing(f"{path.parent.name}의 {path.name}을 읽지 못했다") from error


def cases(out: Path, truth: Split) -> list[Case]:
    if {row["incidentId"] for row in lines(out / "results.jsonl")} != {i.incident_id for i in truth.incidents}:
        raise Missing(f"{out.name}의 사건이 정답 세트와 다르다")
    return read_cases(out / "results.jsonl", truth.incidents)


# ---- 후보 고르기


def counts(answered: list[Case], allowed: frozenset[str]) -> dict[str, int]:
    """맞힌 수. 검증 사건에서 재지 못하는 지표는 빠진다."""
    found = {name: measure for name, measure in measures([case.truth for case in answered], allowed).items() if measure}
    return {name: sum(found[name].count(case)[True] for case in answered) for name in (MAIN, *STRICT) if name in found}


def pick(base: str, versions: Mapping[str, str], sets: Mapping[str, Sequence[Mapping[str, int]]]) -> tuple[str, str]:
    """versions는 버전마다 어댑터의 이름, sets는 모델마다 3회의 맞힌 수다. 고른 이름과 이유를 준다."""
    if len(versions) == 1:
        return next(iter(versions.values())), "후보가 하나다"

    def total(model: str, name: str) -> int:
        return sum(found.get(name, 0) for found in sets[model])

    lower = {v: [name for name in STRICT if total(m, name) < total(base, name)] for v, m in versions.items()}
    kept = [version for version, names in lower.items() if not names]
    if len(kept) == 1:
        (behind,) = versions.keys() - kept
        return versions[kept[0]], f"{behind}는 {', '.join(lower[behind])}이 기본 모델보다 낮다"
    ahead = [
        other[MAIN] > preferred[MAIN]
        for other, preferred in zip(sets[versions[OTHER]], sets[versions[PREFERRED]], strict=True)
    ]
    if all(ahead):
        return versions[OTHER], f"{OTHER}가 3회 모두 더 많이 맞혔다"
    return versions[PREFERRED], f"{OTHER}가 3회 모두 앞서지는 않아 {PREFERRED}로 간다"


def choice(folder: Path, golden: Path) -> dict[str, Any]:
    server = read(folder / "server.json")
    base = server["base"]
    versions = {adapter["version"]: adapter["name"] for adapter in server["adapters"]}
    if len(versions) != len(server["adapters"]) or not versions or not versions.keys() <= {PREFERRED, OTHER}:
        raise Missing(f"후보는 {PREFERRED}와 {OTHER}의 어댑터 하나씩이다. 올라온 것: {server['adapters']}")
    truth, allowed = load_split(golden, "validation"), allowed_templates()
    sets: dict[str, list[dict[str, int]]] = {}
    first = None
    for ids in SETS:
        for model in (base, *versions.values()):
            out = results(folder, "validation", model, ids)
            asked = conditions(environment(out)) | {"ids": None}
            first = first or asked
            if asked != first:
                raise Missing(f"{out.name}을 물은 조건이 다른 결과와 다르다")
            sets.setdefault(model, []).append(counts(cases(out, truth), allowed))
    chosen, reason = pick(base, versions, sets)
    return {"base": base, "chosen": chosen, "reason": reason, "candidates": versions, "right": sets}


def choose(folder: Path, golden: Path) -> None:
    path = folder / "choice.json"
    if path.exists():
        raise SystemExit("이미 골랐다. 다시 고르지 않는다.")
    found = choice(folder, golden)
    write(path, [json.dumps(found, ensure_ascii=False, indent=2)])
    names = [name for name in (MAIN, *STRICT) if name in found["right"][found["base"]][0]]
    print("맞힌 수(ID를 바꿔 3회). 후보를 고르는 데만 쓰고 성능으로 적지 않는다.\n")
    shown = [(m, *(" / ".join(str(s[n]) for s in sets) for n in names)) for m, sets in found["right"].items()]
    print("\n".join(table(["모델", *names], shown)))
    print(f"고른 후보: {found['chosen']}. {found['reason']}.")


# ---- 릴리스 게이트


def on_test(found: Found) -> Condition:
    """scoring.md 4절의 네 조건"""
    name = "고정 테스트의 채택 조건"
    if blocked := [measure for measure, d in found.items() if d and d.blocks]:
        return Condition(name, FAIL, f"막는 지표: {', '.join(described(found, blocked))}")
    if missing := [measure for measure in (MAIN, *STRICT) if not found[measure]]:
        return Condition(name, UNKNOWN, f"재지 못함: {', '.join(missing)}")
    return Condition(name, PASS, f"{MAIN} {BETTER}, 막는 지표 없음")


def on_holdout(families: Mapping[str, Found]) -> Condition:
    """scoring.md 4절의 hold-out 규칙. 개선을 확인하지 못한 계열에서 값이 낮아졌으면 저하를 의심하고 넘기지 않는다."""
    name = "hold-out의 채택 조건"
    hurt, doubted, notes = [], [], []
    improved = 0
    for family, found in families.items():
        main = found[MAIN]
        better = main is not None and main.verdict == BETTER
        improved += better
        worse = [m for m, d in found.items() if d and (d.verdict == WORSE or (m in STRICT and d.blocks))]
        lower = [] if better else [m for m in (MAIN, ACTED) if (d := found[m]) and d.new < d.base and m not in worse]
        hurt += [f"{family} {text}" for text in described(found, worse)]
        doubted += [f"{family} {text}" for text in described(found, lower)]
        doubted += [] if main else [f"{family} {MAIN}를 재지 못함"]
        unmeasured = [m for m in (MAIN, *STRICT) if not found[m]]
        notes.append(
            f"{family}: {BETTER if better else '개선 미확인'}"
            + (f"(잴 사건이 없는 지표: {', '.join(unmeasured)})" if unmeasured else "")
        )
    told = "; ".join(notes)
    if hurt:
        return Condition(name, FAIL, f"{told}. 나빠진 지표: {', '.join(hurt)}")
    if not improved:
        return Condition(name, FAIL, f"{told}. 개선된 계열이 없다")
    if doubted:
        return Condition(name, UNKNOWN, f"{told}. 저하가 의심된다: {', '.join(doubted)}")
    return Condition(name, PASS, told)


def described(found: Found, names: Sequence[str]) -> Iterator[str]:
    for name in names:
        if d := found[name]:
            yield f"{name} {d.base:.3f} → {d.new:.3f}({d.verdict})"


def compare(folder: Path, golden: Path, split: str, base: str, new: str) -> tuple[dict[str, Found], str]:
    """계열마다 비교한 결과와 표. 두 결과를 같은 조건에서 물었을 때만 비교한다."""
    outs = [results(folder, split, model, SETS[0]) for model in (base, new)]
    asked = [conditions(environment(out)) for out in outs]
    if asked[0] != asked[1]:
        differ = [name for name in asked[0] if asked[0][name] != asked[1].get(name)]
        raise Missing(f"{split}을 두 모델에게 다른 조건으로 물었다({', '.join(differ)})")
    truth, allowed = load_split(golden, split), allowed_templates()
    old, now = (by_family(cases(out, truth)) for out in outs)
    found, printed = dict[str, Found](), list[str]()
    for (family, before), (_, after) in zip(old, now, strict=True):
        found[family] = compared(before, after, allowed, truth.joined)
        printed += [f"### {split} {family}".rstrip() + "\n", report(before, after, allowed, truth.joined)]
    return found, "\n".join(printed)


def chosen_by_the_rule(folder: Path, golden: Path) -> Condition:
    name = "정해 둔 규칙으로 고른 후보"
    try:
        kept, now = read(folder / "choice.json"), choice(folder, golden)
    except Missing as error:
        return Condition(name, UNKNOWN, str(error))
    if kept != now:
        return Condition(name, FAIL, "choice.json이 검증 결과에서 다시 고른 것과 다르다")
    return Condition(name, PASS, f"{kept['chosen']}. {kept['reason']}")


def whole_round(folder: Path, base: str, candidates: Sequence[str], new: str) -> list[tuple[str, Path]]:
    """판정에 쓰는 결과 모두와 물은 모델."""
    models = [("validation", model, ids) for ids in SETS for model in (base, *candidates)]
    models += [(split, model, SETS[0]) for split in ONCE for model in (base, new)]
    return [(model, results(folder, split, model, ids)) for split, model, ids in models]


def answered_by_the_asked(folder: Path, base: str, candidates: Sequence[str], new: str) -> Condition:
    name = "물은 모델이 답함"
    wrong, refused = Counter[str](), dict[str, set[str]]()
    try:
        for model, out in whole_round(folder, base, candidates, new):
            up = environment(out)["served"]
            if model != base and up["parent"] != base:
                return Condition(name, FAIL, f"{model}의 기본 모델이 {base}가 아니라 {up['parent']}다")
            calls = lines(out / "calls.jsonl")
            refused[out.name] = {call["incidentId"] for call in calls if "error" in call}
            wrong.update(call["model"] for call in calls if "error" not in call and call["model"] != model)
    except Missing as error:
        return Condition(name, UNKNOWN, str(error))
    if wrong:
        return Condition(name, FAIL, f"다른 이름의 답: {dict(wrong)}")
    for split in ONCE:
        old, now = (refused[results(folder, split, model, SETS[0]).name] for model in (base, new))
        if old != now:
            return Condition(name, UNKNOWN, f"{split}에 한 모델만 거절한 사건이 있다")
    return Condition(name, PASS, "응답의 모델 이름이 모두 물은 이름과 같다")


def on_one_server(folder: Path, base: str, candidates: Sequence[str], new: str) -> Condition:
    """비교하는 둘만이 아니라 회차 전체를 실제 모델에게 같은 설정으로 물었는가. 연습한 결과가 섞이면 여기서 걸린다."""
    name = "실제 모델에게 같은 조건으로 물음"
    outs = [out for _, out in whole_round(folder, base, candidates, new)]
    try:
        asked = [round_conditions(environment(out)) for out in outs]
    except Missing as error:
        return Condition(name, UNKNOWN, str(error))
    if differ := [out.name for out, found in zip(outs, asked, strict=True) if found != asked[0]]:
        return Condition(name, UNKNOWN, f"조건이 다른 결과: {', '.join(differ)}")
    if asked[0]["server"].get("fake", True):
        return Condition(name, UNKNOWN, "가짜 서버거나 서버 기록이 없다")
    return Condition(name, PASS, f"결과 {len(outs)}개의 서버와 설정이 같다")


def not_exposed(folder: Path, base: str) -> Condition:
    name = "노출 경로 점검"
    try:
        found = read(folder / "exposure.json")
        server = environment(results(folder, "test", base, SETS[0]))["server"] or {}
    except Missing as error:
        return Condition(name, UNKNOWN, str(error))
    same = ("fake", "vllmImage", "gatewayImage", "gatewayConfigSha256")
    if [found[n] for n in same] != [server.get(n) for n in same]:
        return Condition(name, UNKNOWN, "점검한 서버가 비교에 쓴 서버와 다르다")
    if found["gatewayConfigSha256"] != sha256(OVERLAY / "model-gateway.conf"):
        return Condition(name, UNKNOWN, "점검한 뒤 Model Gateway 설정이 바뀌었다")
    state = {0: PASS, 1: FAIL}.get(found["exitCode"], UNKNOWN)
    return Condition(name, state, found["output"][-1] if found["output"] else "출력이 없다")


def judged(folder: Path, golden: Path) -> tuple[list[Condition], str]:
    try:
        names = read(folder / "choice.json")
    except Missing as error:
        return [Condition("정해 둔 규칙으로 고른 후보", UNKNOWN, str(error))], ""
    base, new = names["base"], names["chosen"]
    found, printed = [chosen_by_the_rule(folder, golden)], list[str]()
    for split, name in (("test", "고정 테스트의 채택 조건"), ("holdout", "hold-out의 채택 조건")):
        try:
            families, text = compare(folder, golden, split, base, new)
        except Missing as error:
            found.append(Condition(name, UNKNOWN, str(error)))
            continue
        found.append(on_test(families[""]) if split == "test" else on_holdout(families))
        printed.append(text)
    candidates = list(names["candidates"].values())
    found += [
        on_one_server(folder, base, candidates, new),
        answered_by_the_asked(folder, base, candidates, new),
        not_exposed(folder, base),
    ]
    return found, "\n".join(printed)


def overall(found: Sequence[Condition]) -> str:
    states = {condition.state for condition in found}
    return next(state for state in (FAIL, UNKNOWN, PASS) if state in states)


def judge(folder: Path, golden: Path) -> str:
    (folder / "gate.md").unlink(missing_ok=True)  # 도중에 멈췄을 때 전의 판정이 남지 않게
    try:
        found, compared_text = judged(folder, golden)
    except (KeyError, TypeError) as error:
        found, compared_text = [Condition("기록 읽기", UNKNOWN, f"기록의 모양이 다르다: {error!r}")], ""
    verdict = overall(found)
    then = "고른 후보로 바꿀 수 있다" if verdict == PASS else "기본 모델을 유지한다"
    lines = [
        f"# 릴리스 게이트: {verdict}\n",
        f"{then}.\n",
        *table(["조건", "판정", "이유"], [(c.name, c.state, c.reason) for c in found]),
        "배포한 뒤의 노출 경로와 권한 밖 자원 변경 0건(실험 B)은 여기서 보지 않는다. EKS 회차에서 본다.\n",
        *([f"## 비교한 표\n\n{compared_text}"] if compared_text else []),
    ]
    write(folder / "gate.md", ["\n".join(lines).rstrip()])
    print("\n".join(lines[:-1] if compared_text else lines))
    return verdict


def main() -> None:
    parser = argparse.ArgumentParser(description="후보를 고르고, 배포해도 되는지 판정한다")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("choose", "confirm", "judge"):
        command = commands.add_parser(name)
        command.add_argument("folder", type=Path)
        command.add_argument("--golden", type=Path, default=GOLDEN, help="정답 세트 폴더")
    args = parser.parse_args()
    utf8_output()
    try:
        if args.command == "choose":
            choose(args.folder, args.golden)
        elif args.command == "confirm":
            found = chosen_by_the_rule(args.folder, args.golden)
            print(f"{found.name}: {found.state}. {found.reason}")
            raise SystemExit(EXIT[found.state])
        else:
            raise SystemExit(EXIT[judge(args.folder, args.golden)])
    except Missing as error:
        raise SystemExit(f"고르지 못했다: {error}") from error


if __name__ == "__main__":
    main()
