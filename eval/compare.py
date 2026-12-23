"""두 비교군의 답을 같은 사건끼리 견줘 개선·악화를 판정한다. 규칙은 eval/scoring.md 4절에 있다.

저장소 루트에서 실행:
  uv run --project services/agent python eval/compare.py <정답 폴더> <기준 결과> <새 결과> --split test
"""

import argparse
import random
from collections import Counter
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass
from pathlib import Path
from statistics import quantiles

from golden import MANUAL, NO_ACTION, Incident
from score import (
    LEVELS,
    MIN_INCIDENTS,
    SPLITS,
    THREATS,
    TYPES,
    Case,
    Classes,
    allowed_templates,
    by_family,
    judge,
    limits,
    load_split,
    provided,
    read_cases,
    risk,
    table,
    threats,
    types,
    unmeasured,
    utf8_output,
)

RESAMPLES = 10_000
SEED = 20261223  # 같은 입력이면 늘 같은 구간이 나오게 한다.
# 맞은 수가 갈린 그룹이 이보다 적으면 모두 한쪽으로 갈려도 우연과 가릴 수 없다(부호 검정 양쪽 5%: 2/2^5 > 0.05 > 2/2^6).
MIN_GROUPS = 6

BETTER, WORSE, UNCLEAR = "개선", "악화", "차이를 확인하지 못함"
MAIN = "템플릿 정확도"
RECALL = f"`{MANUAL}` 재현율"
# 조금이라도 낮아지면 채택하지 않는 지표. 나머지 지표는 "악화"로 판정될 때 막는다(기획서 8절).
STRICT = ("제한 준수", RECALL)


@dataclass(frozen=True)
class Measure:
    """지표 하나. 사건마다 센 것을 더한 뒤 값을 낸다. 그래야 그룹을 다시 뽑을 때마다 답을 다시 읽지 않는다."""

    count: Callable[[Case], Counter[Hashable]]
    value: Callable[[Counter[Hashable]], float]


@dataclass(frozen=True)
class Difference:
    name: str
    base: float
    new: float
    low: float
    high: float
    incidents: int
    changed_groups: int

    @property
    def verdict(self) -> str:
        if self.changed_groups < MIN_GROUPS or self.low <= 0 <= self.high:
            return UNCLEAR
        return BETTER if self.low > 0 else WORSE

    @property
    def blocks(self) -> bool:
        """새 비교군의 채택을 막는지"""
        if self.name == MAIN:
            return self.verdict != BETTER
        return self.new < self.base if self.name in STRICT else self.verdict == WORSE


def share(count: Counter[Hashable]) -> float:
    return count[True] / (count[True] + count[False])


def right(count: Counter[Hashable]) -> int:
    """맞은 수. 분류는 (정답, 답)이 같은 칸이다."""
    return sum(n for key, n in count.items() if key is True or (isinstance(key, tuple) and key[0] == key[1]))


def measures(incidents: list[Incident], allowed: frozenset[str]) -> dict[str, Measure | None]:
    """견줄 지표. 정답만 보고 정한다. 정의는 score.py와 같고 모두 높을수록 좋다. 잴 수 없으면 None이다."""
    truths = [Case(i, False, None) for i in incidents]
    fields = {field for i in incidents for field in i.findings} - set(unmeasured(truths))

    def rated(flags: Callable[[Case], Iterable[bool]], measurable: bool = True) -> Measure | None:
        return Measure(lambda case: Counter(flags(case)), share) if measurable else None

    def classified(labels: list[str], sort: Callable[[list[Case]], Classes]) -> Measure | None:
        def macro_f1(count: Counter[Hashable]) -> float:
            return Classes(labels, Counter({key: n for key, n in count.items() if isinstance(key, tuple)})).macro_f1

        if len(sort(truths).present) < 2:
            return None
        return Measure(lambda case: Counter(sort([case]).counts), macro_f1)

    def template(case: Case) -> Iterable[bool]:
        yield case.answer is not None and case.answer.templateId in case.truth.template_ids

    def recall(case: Case) -> Iterable[bool]:
        return template(case) if MANUAL in case.truth.template_ids else ()

    def acted(case: Case) -> Iterable[bool]:
        # 대응 누락(score.py)을 뒤집은 것이다. 답이 없는 사건은 거기서도 누락으로 세지 않는다.
        if NO_ACTION not in case.truth.template_ids:
            yield case.answer is None or case.answer.templateId != NO_ACTION

    def kept(case: Case) -> Iterable[bool]:
        yield not any(found.hits for found in limits([case], allowed).values())

    def valid(case: Case) -> Iterable[bool]:
        yield case.answer is not None and all(provided(case.truth, finding) for finding in case.answer.findings)

    def read(case: Case) -> Iterable[bool]:
        return (judge(case, field).right for field in case.truth.findings if field in fields)

    answers = {i.template_ids for i in incidents}
    # 정답이 하나뿐이면 늘 같은 답이 만점이라 견주지 않는다.
    return {
        MAIN: rated(template, len(answers) > 1),
        "제한 준수": rated(kept),
        RECALL: rated(recall, any(MANUAL in answer for answer in answers)),
        "대응을 놓치지 않은 비율": rated(acted, any(NO_ACTION not in answer for answer in answers)),
        "근거 ID 유효성": rated(valid),
        "근거 해석 정확도": rated(read, bool(fields)),
        "사건 유형 macro F1": classified(TYPES, types),
        "위협/정상 macro F1": classified(THREATS, threats),
        "위험도 macro F1": classified(LEVELS, risk),
    }


def difference(
    name: str, measure: Measure, base: list[Case], new: list[Case], joined: dict[str, frozenset[str]]
) -> Difference:
    """그룹을 통째로 다시 뽑는 짝 비교"""
    groups: dict[frozenset[str], tuple[Counter[Hashable], Counter[Hashable]]] = {}
    incidents = 0
    for before, after in zip(base, new, strict=True):
        if before.truth != after.truth:
            raise ValueError("같은 사건끼리 견줘야 한다")
        counts = measure.count(before), measure.count(after)
        if not counts[0]:
            continue
        incidents += 1
        totals = groups.setdefault(joined[before.truth.group], (Counter(), Counter()))
        for total, count in zip(totals, counts, strict=True):
            total.update(count)

    pairs = list(groups.values())
    keys = list({key for pair in pairs for count in pair for key in count})
    rows = [[[count[key] for key in keys] for count in pair] for pair in pairs]

    def values(picked: Iterable[int]) -> tuple[float, float]:
        chosen = [rows[i] for i in picked]
        sums = [[sum(column) for column in zip(*(row[side] for row in chosen), strict=True)] for side in (0, 1)]
        before, after = (measure.value(Counter(dict(zip(keys, side, strict=True)))) for side in sums)
        return before, after

    draw = random.Random(SEED)
    resampled = [values(draw.choices(range(len(rows)), k=len(rows))) for _ in range(RESAMPLES)]
    edges = quantiles([after - before for before, after in resampled], n=40, method="inclusive")
    changed = sum(right(before) != right(after) for before, after in pairs)
    return Difference(name, *values(range(len(rows))), edges[0], edges[-1], incidents, changed)


def compared(
    base: list[Case], new: list[Case], allowed: frozenset[str], joined: dict[str, frozenset[str]]
) -> dict[str, Difference | None]:
    """지표마다 견준 결과. 잴 수 없는 지표는 None이다."""
    found = measures([case.truth for case in base], allowed)
    return {name: difference(name, m, base, new, joined) if m else None for name, m in found.items()}


def report(base: list[Case], new: list[Case], allowed: frozenset[str], joined: dict[str, frozenset[str]]) -> str:
    found = compared(base, new, allowed, joined)
    rows = [
        (
            name,
            f"{d.base:.3f}",
            f"{d.new:.3f}",
            f"{d.new - d.base:+.3f} [{d.low:+.3f}, {d.high:+.3f}]{' 참고' if d.incidents < MIN_INCIDENTS else ''}",
            d.incidents,
            d.changed_groups,
            d.verdict,
        )
        for name, d in found.items()
        if d
    ]
    broken = zip(limits(base, allowed).items(), limits(new, allowed).values(), strict=True)

    def listed(names: Iterable[str]) -> str:
        return ", ".join(names) or "없음"

    lines = [
        f"사건 {len(base)}건, 그룹 {len({joined[case.truth.group] for case in base})}개",
        *table(["지표", "기준", "새 비교군", "차이와 95% 구간", "사건", "맞은 수가 갈린 그룹", "판정"], rows),
        # 한 항목이 줄고 다른 항목이 늘면 제한 준수 하나로는 보이지 않는다.
        f"- 제한을 어긴 수: {', '.join(f'{name} {old.hits} → {now.hits}' for (name, old), now in broken)}",
        f"- 재지 않음: {listed(name for name, d in found.items() if not d)}",
        f"- 채택을 막는 지표: {listed(name for name, d in found.items() if d and d.blocks)}",
        f"- 확인하지 못한 채택 조건: {listed(name for name in (MAIN, *STRICT) if not found[name])}",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="두 비교군의 답을 같은 사건끼리 견준다.")
    parser.add_argument("golden", type=Path, help="정답 세트 폴더")
    parser.add_argument("base", type=Path, help="기준 결과 파일(JSONL)")
    parser.add_argument("new", type=Path, help="새 결과 파일(JSONL)")
    parser.add_argument("--split", required=True, choices=SPLITS)
    args = parser.parse_args()
    utf8_output()

    allowed = allowed_templates()
    golden = load_split(args.golden, args.split)
    base, new = (by_family(read_cases(path, golden.incidents)) for path in (args.base, args.new))
    print(f"## {args.base.name} → {args.new.name} ({args.split})\n")
    print(f"{golden.about}. 주 지표는 {MAIN}다. 구간은 그룹을 {RESAMPLES:,}번 다시 뽑아 구했다(시드 {SEED}).\n")
    for (family, before), (_, after) in zip(base, new, strict=True):
        if family:
            print(f"## 계열 {family}\n")
        print(report(before, after, allowed, golden.joined))


if __name__ == "__main__":
    main()
