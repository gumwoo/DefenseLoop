"""라벨을 확인하고 고른 후보를 외부 시험 세트로 고정한다(eval/external-v1).

저장소에는 요청의 출처, 라벨, 관측과 차단 가운데 어느 로그로 물을지, 요청과 로그의 SHA-256만 넣는다. 요청의 값은
넣지 않는다. 모델에 물을 때는 저장소 밖의 로그가 여기 적힌 SHA-256과 같은지 먼저 본다.

고른 목록은 {"candidates": <candidates.jsonl의 SHA-256>, "attack": [...], "benign": [...]}이고, 줄마다 bucket, order,
testId, kind가 있다. 이미 고정했으면 덮어쓰지 않는다. 같은 자료로 다시 부르면 그대로인지만 본다.

저장소 루트에서 실행: just external-freeze <external-send의 결과 폴더> <고른 목록.json>
"""

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import labels  # noqa: E402
import run  # noqa: E402

FROZEN = run.ROOT / "eval" / "external-v1"
MODES = {"observe": "ALLOW", "block": "BLOCK"}  # 물을 로그와, 그 로그에 적혀 있어야 하는 처리
SEED = "external-v1-mode"

type Row = dict[str, Any]


def chosen_rows(folder: Path, chosen: Path) -> list[Row]:
    """고른 목록에 있는 후보. 목록이 이 결과에서 고른 것인지 보고, 라벨을 붙인다."""
    listed = json.loads(chosen.read_text(encoding="utf-8"))
    written = (folder / "candidates.jsonl").read_bytes()
    if listed["candidates"] != hashlib.sha256(written).hexdigest():
        sys.exit("다른 후보에서 고른 목록이다")
    candidates = {row["testId"]: row for row in map(json.loads, written.decode().splitlines())}
    rows: list[Row] = []
    for label in ("attack", "benign"):
        for one in listed[label]:
            row = candidates.get(one["testId"], {})
            if any(row.get(key) != one[key] for key in ("bucket", "order", "kind")):
                sys.exit(f"고른 목록과 후보가 맞지 않는다: {one['testId']}")
            if (row["bucket"] == "benign") != (label == "benign") or row["sourceLabel"] != label:
                sys.exit(f"라벨이 후보와 다르다: {one['testId']}")
            rows.append({**row, "label": label})
    if len({row["testId"] for row in rows}) != len(rows):
        sys.exit("같은 후보를 두 번 골랐다")
    if over := [name for name, count in Counter(row["bucket"] for row in rows).items() if count > run.BUCKETS[name][0]]:
        sys.exit(f"목표보다 많이 골랐다: {', '.join(over)}")
    return rows


def with_modes(rows: list[Row]) -> list[Row]:
    """관측과 차단을 번갈아 정한다. 통과했는지로 공격을 맞히지 못하게 라벨, 묶음, 유형마다 반반으로 나눈다."""
    names, modes = list(run.BUCKETS), list(MODES)

    def place(row: Row) -> tuple[int, str, str]:
        return names.index(row["bucket"]), row["kind"], run.sources.digest(f"{SEED}:{row['testId']}")

    return [
        {**row, "mode": modes[number % len(modes)]}
        for label in ("attack", "benign")
        for number, row in enumerate(sorted((row for row in rows if row["label"] == label), key=place))
    ]


def frozen(folder: Path, chosen: Path) -> tuple[str, str]:
    """cases.jsonl과 manifest.json에 쓸 글"""
    requests = {row["testId"]: row for row in map(json.loads, labels.read_gz(folder / "requests.jsonl.gz"))}
    logs = {
        mode: {run.golden.read_log(line)[0]: line for line in labels.read_gz(folder / f"{mode}.jsonl.gz")}
        for mode in MODES
    }
    cases = []
    for row in with_modes(chosen_rows(folder, chosen)):
        request = requests[row["testId"]]
        if run.sources.digest(f"{request['method']} {request['uri']}\n{request['body']}") != row["requestSha256"]:
            sys.exit(f"후보와 요청이 맞지 않는다: {row['testId']}")
        log = logs[row["mode"]][row["testId"]]
        seen = run.golden.read_log(log)[1]
        path, _, query = request["uri"].partition("?")
        if [seen[key] for key in ("action", "method", "path", "query")] != [
            MODES[row["mode"]], request["method"], path, query or None,
        ]:  # fmt: skip
            sys.exit(f"{row['mode']} 로그가 그 요청의 것이 아니다: {row['testId']}")
        kept = {key: row[key] for key in ("testId", "label", "bucket", "kind", "mode", "source", "place")}
        cases.append({**kept, "requestSha256": row["requestSha256"], "logSha256": run.sources.digest(log)})
    written = "".join(json.dumps(case, ensure_ascii=False) + "\n" for case in cases)
    env = json.loads((folder / "env.json").read_text(encoding="utf-8"))
    used = {case["source"] for case in cases}
    if missing := used - env["sourceSha256"].keys():
        sys.exit(f"env.json에 자료의 SHA-256이 없다: {', '.join(sorted(missing))}")
    manifest = {
        "version": "external-v1",
        "labelledBy": "ai",
        "checkedByPerson": "first-judgement",  # 첫 AI의 판정 318건. 그 뒤에 바뀐 것은 AI만 봤다.
        "guide": labels.GUIDE,
        "counts": counted(cases),
        "casesSha256": hashlib.sha256(written.encode()).hexdigest(),
        "candidatesSha256": hashlib.sha256((folder / "candidates.jsonl").read_bytes()).hexdigest(),
        "chosenSha256": hashlib.sha256(chosen.read_bytes()).hexdigest(),
        "sourceSha256": {name: value for name, value in env["sourceSha256"].items() if name in used},
        "coraza": env["coraza"],
    }
    return written, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"


def counted(cases: list[Row]) -> Row:
    """라벨과 묶음마다 관측과 차단의 건수"""
    found: Row = {}
    for case in cases:
        modes = found.setdefault(case["label"], {}).setdefault(case["bucket"], dict.fromkeys(MODES, 0))
        modes[case["mode"]] += 1
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path, help="just external-send의 결과 폴더")
    parser.add_argument("chosen", type=Path, metavar="고른 목록.json")
    args = parser.parse_args()
    files = dict(zip(("cases.jsonl", "manifest.json"), frozen(args.folder, args.chosen), strict=True))
    before = {name: (FROZEN / name).read_bytes() for name in files if (FROZEN / name).exists()}
    if before == {name: text.encode() for name, text in files.items()}:
        print("고정한 세트와 같다")
        return
    if before:
        sys.exit(f"이미 고정한 세트와 다르거나 파일 하나가 없다. 덮어쓰지 않는다: {FROZEN}")
    FROZEN.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (FROZEN / name).write_text(text, encoding="utf-8", newline="\n")
    for label, buckets in json.loads(files["manifest.json"])["counts"].items():
        modes = {mode: sum(found[mode] for found in buckets.values()) for mode in MODES}
        print(f"{label}: {sum(modes.values())}건(관측 {modes['observe']}, 차단 {modes['block']})")


if __name__ == "__main__":
    main()
