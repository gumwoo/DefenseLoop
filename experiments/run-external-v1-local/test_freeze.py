"""고정한 외부 시험 세트에 값이 들어가지 않고, 다른 자료로 바뀌지 않는지 본다. 값은 여기서 지어낸 것이다."""

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import freeze
import labels
import pytest
import run
from test_run import record, request

# 고정한 세트. 바꾸려면 여기도 바꿔야 한다. 고정한 뒤에는 바꾸지 않고 새 버전을 만든다.
FROZEN_SHA256 = "0d4d42fd206730ee71909720d093410439c245bce608913bf5e6fe03c0bd27c6"
KEYS = ["testId", "label", "bucket", "kind", "mode", "source", "place", "requestSha256", "logSha256"]


@pytest.fixture
def made(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """결과 폴더와 고른 목록. 후보마다 마지막 하나는 고르지 않았다."""
    monkeypatch.setattr(freeze, "FROZEN", tmp_path / "eval" / "external-v1")
    out = tmp_path / "out"
    out.mkdir()
    rows = [("sqli", "sqli", request(f"a.yaml#{n}", f"/?q=secret{n}")) for n in range(1, 7)]
    rows += [
        ("unseen", kind, request(f"{kind}.yaml#{n}", f"/?q=secret{kind}{n}"))
        for n in range(4)
        for kind in ("php", "ssti")
    ]
    rows += [
        ("benign", "942", request(f"b.json#{n}", f"/?q=secretb{n}", source="wcp", label="benign")) for n in range(9)
    ]  # fmt: skip
    seen: dict[str, int] = {}
    ordered = []
    for bucket, kind, req in rows:
        seen[bucket] = seen.get(bucket, 0) + 1
        ordered.append({"bucket": bucket, "kind": kind, "order": seen[bucket], "request": req})
    logs = {
        "observe": {req.id: [record(req, ["942100", "942999"])] for _, _, req in rows},
        "block": {req.id: [record(req, [], "942100")] for _, _, req in rows},
    }
    run.write_results(out, ordered, logs)
    env = {"sourceSha256": {"crs-tests": "a" * 64, "wcp": "b" * 64, "nuclei": "c" * 64}, "coraza": "image@sha256:0"}
    (out / "env.json").write_text(json.dumps(env), encoding="utf-8")
    listed: dict[str, Any] = {"candidates": hashlib.sha256((out / "candidates.jsonl").read_bytes()).hexdigest()}
    listed |= {"attack": [], "benign": []}
    for row in ordered:
        if row["order"] != seen[row["bucket"]]:
            one = {"bucket": row["bucket"], "order": row["order"], "testId": row["request"].id, "kind": row["kind"]}
            listed["benign" if row["bucket"] == "benign" else "attack"].append(one)
    chosen = tmp_path / "chosen.json"
    chosen.write_text(json.dumps(listed), encoding="utf-8")
    return out, chosen


def changed(chosen: Path, edit: Any) -> None:
    listed = json.loads(chosen.read_text(encoding="utf-8"))
    edit(listed)
    chosen.write_text(json.dumps(listed), encoding="utf-8")


def test_only_the_source_and_hashes_are_kept(made: tuple[Path, Path]) -> None:
    written, manifest = freeze.frozen(*made)
    cases = [json.loads(line) for line in written.splitlines()]
    assert all(list(case) == KEYS for case in cases) and len(cases) == 5 + 7 + 8
    assert "secret" not in written + manifest
    logs = {
        mode: {run.golden.read_log(line)[0]: line for line in labels.read_gz(made[0] / f"{mode}.jsonl.gz")}
        for mode in freeze.MODES
    }
    assert all(run.sources.digest(logs[case["mode"]][case["testId"]]) == case["logSha256"] for case in cases)
    requests = {row["testId"]: row for row in map(json.loads, labels.read_gz(made[0] / "requests.jsonl.gz"))}
    for case in cases:
        request = requests[case["testId"]]
        text = f"{request['method']} {request['uri']}\n{request['body']}"
        assert case["requestSha256"] == hashlib.sha256(text.encode()).hexdigest()
    found = json.loads(manifest)
    files = {"candidatesSha256": made[0] / "candidates.jsonl", "chosenSha256": made[1]}
    assert all(found[key] == hashlib.sha256(path.read_bytes()).hexdigest() for key, path in files.items())
    assert (found["guide"], found["coraza"]) == (labels.GUIDE, "image@sha256:0")
    assert (found["labelledBy"], found["checkedByPerson"]) == ("ai", "first-judgement")
    assert set(found["sourceSha256"]) == {"crs-tests", "wcp"}
    assert found["casesSha256"] == hashlib.sha256(written.encode()).hexdigest()


def test_passing_or_being_blocked_does_not_tell_the_label(made: tuple[Path, Path]) -> None:
    cases = [json.loads(line) for line in freeze.frozen(*made)[0].splitlines()]
    for key in ("label", "bucket", "kind"):
        modes = Counter((case[key], case["mode"]) for case in cases)
        for name in {case[key] for case in cases}:
            assert abs(modes[name, "observe"] - modes[name, "block"]) <= 1


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (lambda found: found.update(candidates="0" * 64), "다른 후보에서"),
        (lambda found: found["attack"][0].update(order=9), "맞지 않는다"),
        (lambda found: found["attack"][0].update(kind="xss"), "맞지 않는다"),
        (lambda found: found["attack"][0].update(bucket="xss"), "맞지 않는다"),
        (lambda found: found["attack"][0].update(testId="ext-none"), "맞지 않는다"),
        (lambda found: found["attack"].append(found["benign"].pop()), "라벨이 후보와 다르다"),
        (lambda found: found["attack"].append(found["attack"][0]), "두 번"),
    ],
)
def test_a_list_that_does_not_match_is_not_frozen(made: tuple[Path, Path], edit: Any, message: str) -> None:
    changed(made[1], edit)
    with pytest.raises(SystemExit, match=message):
        freeze.frozen(*made)


def test_logs_and_requests_of_another_run_are_not_frozen(made: tuple[Path, Path]) -> None:
    out, _ = made
    kept = {path.name: path.read_bytes() for path in out.iterdir()}

    def refused(message: str) -> None:
        with pytest.raises(SystemExit, match=message):
            freeze.frozen(*made)
        for name, content in kept.items():
            (out / name).write_bytes(content)

    # 관측과 차단이 바뀌었다.
    (out / "observe.jsonl.gz").write_bytes(kept["block.jsonl.gz"])
    refused("로그가 그 요청의 것이 아니다")
    # 시험 ID는 같고 요청이 다르다.
    lines = [line.replace("secret", "other") for line in labels.read_gz(out / "observe.jsonl.gz")]
    run.write_gz(out / "observe.jsonl.gz", lines)
    refused("로그가 그 요청의 것이 아니다")
    lines = [line.replace("secret", "other") for line in labels.read_gz(out / "requests.jsonl.gz")]
    run.write_gz(out / "requests.jsonl.gz", lines)
    refused("후보와 요청이 맞지 않는다")
    (out / "env.json").write_text(json.dumps({"sourceSha256": {"wcp": "b"}, "coraza": ""}), encoding="utf-8")
    refused("SHA-256이 없다: crs-tests")


def test_no_more_than_the_target_is_frozen(made: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(run.BUCKETS, "sqli", (5, ("sqli",)))
    freeze.frozen(*made)
    monkeypatch.setitem(run.BUCKETS, "sqli", (4, ("sqli",)))
    with pytest.raises(SystemExit, match="목표보다 많이 골랐다: sqli"):
        freeze.frozen(*made)


def test_a_frozen_set_is_not_changed(
    made: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["freeze.py", *map(str, made)])
    freeze.main()
    assert capsys.readouterr().out == "attack: 12건(관측 6, 차단 6)\nbenign: 8건(관측 4, 차단 4)\n"
    before = {path.name: path.read_bytes() for path in freeze.FROZEN.iterdir()}
    freeze.main()
    assert capsys.readouterr().out == "고정한 세트와 같다\n"
    for name, content in before.items():  # 한 파일만 다르거나 없어도 멈춘다.
        (freeze.FROZEN / name).write_bytes(content + b"\n")
        with pytest.raises(SystemExit, match="덮어쓰지 않는다"):
            freeze.main()
        (freeze.FROZEN / name).unlink()
        with pytest.raises(SystemExit, match="덮어쓰지 않는다"):
            freeze.main()
        (freeze.FROZEN / name).write_bytes(content)
    changed(made[1], lambda found: found["attack"].pop())
    with pytest.raises(SystemExit, match="덮어쓰지 않는다"):
        freeze.main()
    assert {path.name: path.read_bytes() for path in freeze.FROZEN.iterdir()} == before


def test_the_committed_set_is_the_one_that_was_frozen() -> None:
    written = (freeze.FROZEN / "cases.jsonl").read_bytes()
    manifest = json.loads((freeze.FROZEN / "manifest.json").read_text(encoding="utf-8"))
    cases = [json.loads(line) for line in written.decode().splitlines()]
    assert hashlib.sha256(written).hexdigest() == manifest["casesSha256"] == FROZEN_SHA256
    assert freeze.counted(cases) == manifest["counts"]
    assert all(list(case) == KEYS for case in cases)
    assert all(re.fullmatch(r"[0-9a-f]{64}", case[key]) for case in cases for key in ("requestSha256", "logSha256"))
    assert len({case["requestSha256"] for case in cases}) == len({case["testId"] for case in cases}) == len(cases)
    assert (manifest["labelledBy"], manifest["checkedByPerson"]) == ("ai", "first-judgement")
