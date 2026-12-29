"""받아 둔 외부 요청을 외부와 끊긴 Docker 네트워크의 Coraza로 보내고, 외부 시험 세트의 후보를 고른다.

  1. 관측(모든 규칙이 기록만)으로 모두 보낸다. 명령 주입 규칙(932)에 걸리는지는 관측에서만 알 수 있다
  2. 시험에 쓸 수 없는 요청을 빼고 단계마다 수를 센다(docs/design/attack-coverage.md 6절)
  3. 비슷한 요청은 하나만 남기고, 한 IP나 한 사이트에서 뽑는 수를 제한한다
  4. 남은 것을 차단(내용 규칙이 막음)으로 한 번 더 보내고, 라벨을 확인할 때 읽을 순서를 정한다

여기서 정하는 라벨과 유형은 자료가 말하는 것이다. 정답은 따로 확인한다(labels.py). 요청의 값은 화면에 나오지 않는다.
결과에는 공격 값이 그대로 들어 있어 git 저장소 안의 폴더는 받지 않는다. 떠 있는 kind에는 보내지 않는다.

저장소 루트에서 실행: just external-send <자료 폴더> <새 결과 폴더>
"""

import argparse
import gzip
import hashlib
import importlib.util
import json
import platform
import re
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from itertools import zip_longest
from pathlib import Path
from types import ModuleType
from typing import Any, NamedTuple
from urllib.parse import parse_qsl

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
REQUESTS = ROOT / "waf" / "requests"
NETWORK, CORAZA, SENDER = "dl-run-external-v1", "dl-run-external-v1-coraza", "dl-run-external-v1-sender"
SENDER_IMAGE = "python:3.13-slim@sha256:70729b46c69b4f1e97c4822c1af3df53a1476cf5ddc6c087c0c10bc3a5678c2f"
PER_SITE = 300  # 정상 요청을 사이트마다 보낼 수. 최종에는 사이트마다 PER_ORIGIN건까지만 쓴다.
PER_ORIGIN = 3  # 한 IP(유형마다)나 한 사이트에서 뽑는 수
PER_QUEUE = 150  # 유형과 자료마다 남길 후보의 수. 목표보다 넉넉하면 된다.
SEED = "external-v1"
# 묶음 → 목표 건수, 유형. 정상의 유형은 걸린 규칙의 앞 세 자리이고, 드문 것부터 적는다.
BUCKETS: dict[str, tuple[int, tuple[str, ...]]] = {
    "sqli": (15, ("sqli",)),
    "xss": (15, ("xss",)),
    "path": (10, ("path",)),
    "file": (20, ("file",)),
    "remote": (20, ("rfi", "ssrf")),
    "unseen": (40, ("php", "nodejs", "ssti", "java", "xxe")),
    "benign": (120, ("913", "943", "944", "933", "934", "931", "930", "941", "942")),
}
BUCKET_OF = {kind: bucket for bucket, (_, kinds) in BUCKETS.items() for kind in kinds}
HOLDOUT_RULES = "932"
MAX_LOG = 3000  # 근거로 넣을 로그의 글자 수. 더 길면 지시문, 문서와 합쳐 모델의 입력 한도(8,192토큰)를 넘을 수 있다.
MAX_LOST = 0.001  # 로그가 하나가 아닌 요청이 이보다 많으면 전송이 온전하지 않다.
# types-v1의 SSRF 공격과 정상에 쓴 주소. 민감 파일의 종류처럼 학습과 검증에 쓴 것은 시험에 쓰지 않는다.
LEARNED_ADDRESSES = re.compile(r"169\.254\.169\.254|localhost|127\.0\.0\.1")
# 941130은 HTML 속성에도 걸린다. 외부 자료를 불러오는 XML만 XXE로 본다.
EXTERNAL_XML = re.compile(r"<!entity|<!doctype|xinclude|schemalocation")
FOUND_WITHIN = re.compile(r" found within [A-Z_]+(?::.*?)?: ", re.DOTALL)

type Row = dict[str, Any]


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclass와 따로 띄운 프로세스가 모듈을 이 이름으로 찾는다.
    spec.loader.exec_module(module)
    return module


sources = load("external_sources", HERE / "sources.py")
sys.path.insert(0, str(ROOT / "eval"))  # build_golden이 옆의 파일을 import한다.
base = load("run_train_v1", ROOT / "experiments" / "run-train-v1-local" / "run.py").sender
golden = load("build_golden", ROOT / "eval" / "build_golden.py")
load("types_v1_values", REQUESTS / "types_v1_values.py")  # types_v1이 import한다.
types_v1 = load("types_v1", REQUESTS / "types_v1.py")
MAX_SIMILARITY = sys.modules["train_v1"].MAX_SIMILARITY
eval_v1, settings, docker = base.eval_v1, base.policy_probe, base.docker


# ---- 보내기


class Coraza:
    """로컬 kind와 같은 이미지와 설정의 Coraza. 로그는 디스크에 두지 않고 나오는 대로 읽는다."""

    def __init__(self, policy: Path) -> None:
        self.lines: dict[str, list[str]] = defaultdict(list)
        self.image: str = settings.probe.image("deploy/overlays/local/coraza.yaml")
        script = ROOT / "deploy" / "overlays" / "local" / "coraza-run.sh"
        self.process = subprocess.Popen(
            [
                "docker", "run", "--rm", "--pull", "never", "--log-driver", "none", "--name", CORAZA,
                "--network", NETWORK, "--user", "1000:1000", "--memory", settings.MEMORY_LIMIT,
                "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
                "-e", f"BACKEND={SENDER}:3000", "-e", "PORT=8080",
                "-e", f"ANOMALY_INBOUND={settings.ANOMALY_THRESHOLD}",
                "-e", f"ANOMALY_OUTBOUND={settings.ANOMALY_THRESHOLD}",
                "-e", "CORAZA_AUDIT_ENGINE=On", "-e", f"CORAZA_AUDIT_LOG_PARTS={settings.AUDIT_PARTS}",
                "-e", f"CORAZA_REQ_BODY_LIMIT={settings.BODY_LIMIT}",
                "-v", f"{policy}:/opt/defenseloop/policy:ro",
                "-v", f"{script}:/opt/defenseloop/run/coraza-run.sh:ro",
                self.image, "sh", "/opt/defenseloop/run/coraza-run.sh",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace",
        )  # fmt: skip
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            if line.startswith("{") and '"transaction"' in line:
                try:
                    headers = json.loads(line)["transaction"]["request"]["headers"]
                except ValueError:
                    continue  # 깨진 줄. 그 요청은 로그가 없는 것으로 세어진다(check_logs).
                if test_id := headers.get(base.generate.TEST_ID_HEADER.lower()):
                    self.lines[test_id[0]].append(line.rstrip("\r\n"))

    def take(self, statuses: dict[str, str]) -> dict[str, list[str]]:
        """보낸 요청의 로그. 늦게 나오는 로그는 5초 동안 새로 나오는 것이 없을 때까지 기다린다."""
        expected, seen, quiet = sum(status != "none" for status in statuses.values()), -1, 0
        while len(self.lines) < expected and quiet < 5:
            quiet = quiet + 1 if len(self.lines) == seen else 0
            seen = len(self.lines)
            time.sleep(1)
        taken, self.lines = self.lines, defaultdict(list)
        return taken


def send(requests: list[Any], policy: str) -> dict[str, str]:
    """요청을 컨테이너의 표준 입력으로 넘긴다. 시험 ID → 응답 코드."""
    command = [
        "docker", "run", "-i", "--rm", "--pull", "never", "--name", SENDER, "--network", NETWORK,
        "--user", "65532:65532", "--memory", "256m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "-v", f"{HERE / 'sender.py'}:/sender.py:ro", SENDER_IMAGE,
        "python", "-I", "/sender.py", CORAZA, hashlib.sha256(policy.encode()).hexdigest(),
    ]  # fmt: skip
    lines = (json.dumps({"id": r.id, "method": r.method, "uri": r.uri, "body": r.body, "headers": headers_of(r)})
             for r in requests)  # fmt: skip
    done = subprocess.run(command, input="\n".join(lines) + "\n", capture_output=True, encoding="utf-8", check=False)
    if done.returncode:
        sys.exit(f"보내지 못했다: {done.stderr.strip().splitlines()[-1:]}")
    return dict(line.split(" ") for line in done.stdout.splitlines())


def headers_of(request: Any) -> dict[str, str]:
    """본문을 읽는 방법을 정하는 Content-Type만 자료의 것을 쓴다. 나머지는 우리 시험 요청과 같다."""
    headers = {**base.generate.BASE_HEADERS, base.generate.TEST_ID_HEADER: request.id}
    if request.body and not unusable_header(request.content_type):
        headers["Content-Type"] = request.content_type
    return headers


def unusable_header(value: str) -> bool:
    return not value or bool(re.search(r"[\r\n\x00]", value))


# ---- 고르기


def kind_of(request: Any, rules: Iterable[str]) -> str | None:
    """공격은 자료가 말한 유형의 규칙에 걸렸을 때 그 유형이다. 말한 것이 없으면 걸린 유형이 하나일 때만 정한다."""
    if request.label == "benign":
        groups = {rule[:3] for rule in rules}
        return next((kind for kind in BUCKETS["benign"][1] if kind in groups), None)
    found = {kind for kind in map(sources.family, rules) if kind}
    if request.kind:
        return request.kind if request.kind in found else None
    return found.pop() if len(found) == 1 else None


class Judgement(NamedTuple):
    kind: str | None
    reason: str = ""  # 쓰지 않는 이유
    rules: tuple[str, ...] = ()
    matched: tuple[str, ...] = ()  # 규칙에 걸린 값


def matched_values(log: Row) -> tuple[str, ...]:
    """로그의 "Matched Data: 걸린 부분 found within ARGS:q: 값"에서 값. 값이 없으면 걸린 부분을 쓴다."""
    found = []
    for row in log["matchedData"]:
        part, *rest = FOUND_WITHIN.split(row["text"], maxsplit=1)
        value = rest[0] if rest and rest[0].strip() else part.split(" found within ")[0]
        found.append(value.removeprefix("Matched Data: "))
    return tuple(dict.fromkeys(value for value in found if value.strip()))


def judge(request: Any, lines: list[str]) -> Judgement:
    if len(lines) != 1:
        return Judgement(None, "로그가 하나가 아님")
    log = golden.read_log(lines[0])[1]
    rules, matched = golden.rules_of(log), matched_values(log)
    groups = {golden.rule_kind(rule) for rule in rules}
    kind = kind_of(request, rules)
    reason = ""
    if log["action"] == "BLOCK":
        reason = "관측인데 이미지의 기본 설정이 막음"
    elif any(rule.startswith(HOLDOUT_RULES) for rule in rules):
        reason = "명령 주입 규칙(932)에 걸림"
    elif groups - {"content"}:
        reason = "내용 규칙이 아닌 규칙에 걸림"
    elif not groups:
        reason = "규칙에 걸리지 않음"
    elif kind is None or (kind == "xxe" and not EXTERNAL_XML.search(request.text)):
        reason = "자료의 유형과 다르거나 유형을 하나로 정하지 못함"
    elif not matched:
        reason = "걸린 값이 로그에 보이지 않음"
    elif len(json.dumps(log, ensure_ascii=False)) > MAX_LOG:
        reason = "로그가 길어 모델에 넣을 수 없음"
    elif kind in ("file", "930") and any(name in request.text for name in types_v1.KINDS):
        reason = "학습이나 검증에 쓴 종류의 파일"
    elif kind in ("ssrf", "934") and LEARNED_ADDRESSES.search(request.text):
        reason = "학습이나 검증에 쓴 종류의 주소"
    return Judgement(None if reason else kind, reason, rules, matched)


def leaves(value: object) -> Iterable[str]:
    if isinstance(value, dict | list):
        for inner in value.values() if isinstance(value, dict) else value:
            yield from leaves(inner)
    else:
        yield str(value)


def values_of(request: Any) -> list[str]:
    """요청에 든 값. 나눌 수 없는 쿼리와 본문은 통째로 쓰고, 둘 다 없으면 경로다."""
    path, _, query = request.uri.partition("?")
    found: list[str] = []
    for text in filter(None, (query, request.body)):
        pairs = [value for _, value in parse_qsl(text, errors="replace")]
        if text is request.body and "json" in request.content_type:
            try:
                pairs = list(leaves(json.loads(text)))
            except ValueError, RecursionError:
                pairs = []
        elif text is request.body and "xml" in request.content_type:
            pairs = []
        found += [value for value in pairs if value.strip()] or [text]
    return found or [path]


def shingles(value: object) -> set[str]:
    """학습용 세트의 검사(waf/requests/train_v1.py)와 같게 자른 조각"""
    text = eval_v1.value_key(value)
    return {text[at : at + 3] for at in range(max(1, len(text) - 2))}


def alike(mine: set[str], others: Iterable[set[str]]) -> bool:
    return any(len(mine & other) >= MAX_SIMILARITY * len(mine | other) for other in others)


def learned_values() -> list[set[str]]:
    """학습과 검증에 쓴 값. 다른 분할의 행은 읽자마자 버린다."""
    rows = [
        json.loads(line)
        for name in ("eval-v1", "train-v1", "types-v1")
        for line in (REQUESTS / name / "requests.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    return [shingles(row["value"]) for row in rows if row["split"] in ("train", "validation")]


def order_key(request: Any) -> str:
    return hashlib.sha256(f"{SEED}:{request.id}".encode()).hexdigest()


def choose(judged: list[tuple[Any, Judgement]], learned: list[set[str]]) -> tuple[list[Row], list[Row]]:
    """비슷한 것과 한곳에 몰린 것을 뺀 후보, 뺀 것과 이유."""
    kept: list[Row] = []
    left: list[Row] = []
    by_kind: dict[str | None, list[tuple[Any, Judgement]]] = defaultdict(list)
    for request, found in judged:
        by_kind[found.kind].append((request, found))
    taken: Counter[tuple[str, ...]] = Counter()
    for kind in (kind for _, kinds in BUCKETS.values() for kind in kinds):
        seen: list[set[str]] = []
        for request, found in sorted(by_kind[kind], key=lambda pair: order_key(pair[0])):
            where = ("site", request.origin) if request.label == "benign" else (kind, request.source, request.origin)
            limited = request.source in ("wcp", "zenodo")
            matched = [shingles(value) for value in found.matched]
            if limited and taken[where] >= PER_ORIGIN:
                reason = "한 IP나 한 사이트에서 정한 수를 넘음"
            elif taken[(kind, request.source)] >= PER_QUEUE:
                reason = "후보가 이미 넉넉함"
            elif any(alike(piece, learned) for piece in [*matched, *map(shingles, values_of(request))]):
                reason = "학습이나 검증의 값과 비슷함"
            elif any(alike(piece, seen) for piece in matched):
                reason = "다른 후보와 비슷함"
            else:
                kept.append({"request": request, "kind": kind, "turn": taken[where] if limited else 0})
                taken[where] += 1
                taken[(kind, request.source)] += 1
                seen += matched
                continue
            left.append(left_out(request, reason, found.rules))
    return kept, left


def left_out(request: Any, reason: str, rules: Iterable[str] = ()) -> Row:
    place = {"testId": request.id, "source": request.source, "place": request.place}
    return {**place, "reason": reason, "rules": list(rules)}


def in_reading_order(kept: list[Row]) -> list[Row]:
    """유형과 자료를 번갈아 놓는다. 앞에서부터 목표 건수를 채우면 한 자료나 한 유형에 몰리지 않는다."""
    ordered = []
    for bucket, (_, kinds) in BUCKETS.items():
        queues: dict[tuple[str, str], list[Row]] = defaultdict(list)
        for row in sorted(kept, key=lambda row: (row["turn"], order_key(row["request"]))):
            if row["kind"] in kinds:
                queues[(row["kind"], row["request"].source)].append(row)
        rounds = zip_longest(*(queues[key] for key in sorted(queues)))
        flat = [row for turn in rounds for row in turn if row is not None]
        ordered += [{**row, "bucket": bucket, "order": number} for number, row in enumerate(flat, start=1)]
    return ordered


# ---- 적기


def file_hash(path: Path) -> str:
    """파일 하나, 또는 폴더에 든 파일들의 이름과 내용의 해시"""
    total = hashlib.sha256()
    for file in (
        [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file() and ".git" not in p.parts)
    ):
        if file != path:
            total.update(file.relative_to(path).as_posix().encode())
        with file.open("rb") as opened:
            while part := opened.read(1 << 20):
                total.update(part)
    return total.hexdigest()


def write_gz(path: Path, lines: Iterable[str]) -> None:
    with gzip.open(path, "wt", encoding="utf-8", errors="surrogateescape", newline="\n") as file:
        file.writelines(line + "\n" for line in lines)


def write_results(out: Path, ordered: list[Row], logs: dict[str, dict[str, list[str]]]) -> None:
    """candidates.jsonl에는 공격 값이 없다. 나머지는 저장소에 넣지 않는다."""
    rows = []
    for row in ordered:
        request = row["request"]
        rows.append(
            {
                "testId": request.id, "bucket": row["bucket"], "order": row["order"], "kind": row["kind"],
                "sourceLabel": request.label, "source": request.source, "place": request.place,
                "origin": request.origin,
                "rules": list(golden.rules_of(golden.read_log(logs["observe"][request.id][0])[1])),
                "requestSha256": sources.digest(f"{request.method} {request.uri}\n{request.body}"),
            }
        )  # fmt: skip
    base.write_jsonl(out / "candidates.jsonl", rows)
    write_gz(
        out / "requests.jsonl.gz",
        (json.dumps({"testId": r.id, "method": r.method, "uri": r.uri, "body": r.body, "contentType": r.content_type})
         for r in (row["request"] for row in ordered)),
    )  # fmt: skip
    for mode, lines in logs.items():
        write_gz(out / f"{mode}.jsonl.gz", (lines[row["request"].id][0] for row in ordered))


def summary(ordered: list[Row]) -> Row:
    result: Row = {}
    for bucket, (target, _) in BUCKETS.items():
        mine = [row for row in ordered if row["bucket"] == bucket]
        by = Counter(f"{row['kind']} {row['request'].source}" for row in mine)
        origins = len({row["request"].origin for row in mine})
        result[bucket] = {"target": target, "candidates": len(mine), "origins": origins, "by": dict(sorted(by.items()))}
    return result


def outside_git(out: Path) -> None:
    if any((parent / ".git").exists() for parent in (out.resolve(), *out.resolve().parents)):
        sys.exit("결과에는 공격 값이 그대로 들어 있다. git 저장소 밖의 폴더를 준다.")


def prepare(folder: Path, out: Path) -> None:
    outside_git(out)
    if out.exists() and any(out.iterdir()):
        sys.exit(f"결과 폴더가 비어 있지 않다. 새 폴더를 준다: {out}")
    if not (folder / "SOURCES.txt").is_file():
        sys.exit(f"자료 폴더가 아니다(SOURCES.txt가 없다): {folder}")
    for image in (SENDER_IMAGE, settings.probe.image("deploy/overlays/local/coraza.yaml")):
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False).returncode:
            sys.exit(f"이 PC에 이미지가 없거나 Docker가 꺼져 있다: {image}")
    if left := remaining():
        sys.exit(f"같은 이름의 컨테이너나 네트워크가 있다. 다른 실행이 돌고 있는지 본다: {left}")


def remaining(check: bool = True) -> list[str]:
    containers = docker("ps", "-a", "--format", "{{.Names}}", check=check)
    networks = docker("network", "ls", "--format", "{{.Name}}", check=check)
    return sorted({CORAZA, SENDER, NETWORK} & {*containers.split(), *networks.split()})


def check_logs(requests: list[Any], logs: dict[str, list[str]]) -> None:
    """Coraza가 도중에 죽으면 답도 로그도 없다. 그런 실행으로 후보를 고르지 않는다."""
    lost = sum(len(logs.get(request.id, [])) != 1 for request in requests)
    if lost > len(requests) * MAX_LOST:
        sys.exit(f"{len(requests)}건 가운데 {lost}건의 로그가 하나가 아니다. 결과를 남기지 않는다.")


def measure(requests: list[Any]) -> tuple[list[Row], list[Row], dict[str, dict[str, list[str]]], Row]:
    """후보(읽을 순서대로), 뺀 것, 두 번 보낸 로그, 환경."""
    docker("network", "create", "--internal", NETWORK)
    try:
        with tempfile.TemporaryDirectory() as policy_folder:
            coraza = Coraza(Path(policy_folder))
            observed = coraza.take(send(requests, ""))
            check_logs(requests, observed)
            judged = [(request, judge(request, observed.get(request.id, []))) for request in requests]
            left = [left_out(request, found.reason, found.rules) for request, found in judged if not found.kind]
            kept, more = choose([pair for pair in judged if pair[1].kind], learned_values())
            left += more
            print(f"관측을 마쳤다. 차단으로 보낼 후보 {len(kept)}건", flush=True)

            blocking = base.content_rules()
            policy = "".join(f'SecRuleUpdateActionById {rule} "deny,status:403"\n' for rule in blocking)
            (Path(policy_folder) / "defenseloop.conf").write_text(policy, encoding="utf-8", newline="\n")
            chosen = [row["request"] for row in kept]
            blocked = coraza.take(send(chosen, policy))
            check_logs(chosen, blocked)
    finally:
        docker("rm", "-f", SENDER, CORAZA, check=False)
        docker("network", "rm", NETWORK, check=False)
        if names := remaining(check=False):  # 여기서 멈추면 앞의 오류가 가려진다.
            print(f"지우지 못한 컨테이너나 네트워크가 있다: {names}", file=sys.stderr)
    stopped = []
    for row in kept:
        request, lines = row["request"], blocked.get(row["request"].id, [])
        if len(lines) == 1 and golden.decision_of(golden.read_log(lines[0])[1]) == "content":
            stopped.append(row)
        else:
            left.append(left_out(request, "차단에서 내용 규칙이 막지 않음"))
    env = {"coraza": coraza.image, "blockingRules": blocking}
    return in_reading_order(stopped), left, {"observe": observed, "block": blocked}, env


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path, help="받아 둔 자료 폴더")
    parser.add_argument("out", type=Path, help="새 결과 폴더. 저장소 밖이어야 한다")
    parser.add_argument("--per-site", type=int, default=PER_SITE, help="정상 요청을 사이트마다 보낼 수")
    args = parser.parse_args()
    prepare(args.folder, args.out)
    collected = sources.collect(args.folder, args.per_site)
    requests = [request for found, _ in collected.values() for request in found]
    if len({request.id for request in requests}) != len(requests):
        sys.exit("시험 ID가 겹친다.")
    print(f"보낼 요청 {len(requests)}건", flush=True)
    vars(base).update(CORAZA=CORAZA)  # content_rules가 자기 모듈의 이 이름을 읽는다.
    ordered, left, logs, env = measure(requests)

    args.out.mkdir(parents=True, exist_ok=True)
    write_results(args.out, ordered, logs)
    write_gz(args.out / "left-out.jsonl.gz", (json.dumps(row, ensure_ascii=False) for row in left))
    reasons: dict[str, Counter[str]] = defaultdict(Counter)
    for row in left:
        reasons[row["source"]][row["reason"]] += 1
    counts = {
        "sources": {
            name: {
                "droppedBeforeSending": dict(dropped.most_common()),
                "sent": len(found),
                "droppedAfterSending": dict(reasons[name].most_common()),
                "candidates": sum(row["request"].source == name for row in ordered),
            }
            for name, (found, dropped) in collected.items()
        },
        "buckets": summary(ordered),
    }
    base.write_json(args.out / "counts.json", counts)
    files = {
        "zenodo": "zenodo-modsec/owasp.zip",
        "wcp": "wcp-legitimate/legitimate.zip",
        "httpparams": "httpparams/payload_full.csv",
        "gotestwaf": "gotestwaf/testcases",
        "crs-tests": "crs-tests/tests",
        "nuclei": "nuclei/http",
    }
    about = {
        "kind": "local-docker",
        "note": "외부와 끊긴 네트워크에서 관측으로 한 번, 후보만 차단으로 한 번. 앱 자리에는 200만 답하는 서버",
        "date": datetime.now(UTC).date().isoformat(),
        "os": platform.platform(),
        "sender": SENDER_IMAGE,
        "perSite": args.per_site,
        "sourceSha256": {name: file_hash(args.folder / path) for name, path in files.items()},
    }
    base.write_json(args.out / "env.json", {**about, **env})
    for bucket, row in counts["buckets"].items():
        print(f"{bucket}: 목표 {row['target']}, 후보 {row['candidates']}(출처 {row['origins']}곳)")


if __name__ == "__main__":
    main()
