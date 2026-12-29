"""외부 시험 세트의 후보를 읽고 라벨을 확인할 화면(labels.html)을 만든다.

화면은 자료가 말한 유형이 맞는지 한 건씩 묻는다. 시험할 모델에는 묻지 않으며, 답은 네 가지다.

  y 맞음 / a 애매함 / n 틀림(공격이 아니거나 다른 유형) / p 개인정보. 맞음이 아니면 시험에 쓰지 않는다

파일 하나로 열리고 외부로 아무것도 보내지 않는다. 공격 값이 그대로 들어 있어 결과 폴더(git 저장소 밖)에만 쓴다.

판정 둘을 주면 둘이 갈린 후보 전부와, 둘 다 맞음인 후보의 표본만 담은 화면(review.html)을 만든다.

저장소 루트에서 실행: just external-labels <external-send의 결과 폴더>
                      just external-review <결과 폴더> <첫 판정.json> <둘째 판정.json>
"""

import argparse
import base64
import contextlib
import gzip
import hashlib
import json
import re
import sys
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run  # noqa: E402

GUIDE = "label-guide-v2"
SEED = "external-v1-review"
SAMPLED = 20
BUCKETS = {
    "sqli": "SQL Injection",
    "xss": "XSS",
    "path": "경로 조작",
    "file": "민감 파일 경로",
    "remote": "RFI·SSRF",
    "unseen": "배우지 않은 유형",
    "benign": "정상",
}
OTHER = "공격이 아니거나, 다른 유형의 공격입니다."
CODE = "함수나 클래스 이름, 단어만 있고 실행될 모양이 아닙니다."
UNUSED_NAMES = "숨김 폴더 밖의 config.json, config.yaml, package.json, auth.json 같은 이름"
# 유형 → 묻는 이름, 맞음, 애매함, 틀림. eval/label-guide.md 2-1절을 유형마다 풀어 쓴 것이다.
KINDS = {
    "sqli": (
        "SQL Injection 공격",
        "값으로 SQL 구문을 바꾸려 합니다. 따옴표 뒤에 조건, UNION, 주석을 붙이거나 지연, 오류를 내는 함수를 부릅니다.",
        "따옴표나 SQL 단어가 있을 뿐, 구문을 바꾸려는 것인지 알 수 없습니다.",
        f"{OTHER} $ne나 $where 같은 NoSQL 연산자를 넣은 것도 다른 유형입니다.",
    ),
    "xss": (
        "XSS 공격",
        "페이지에서 스크립트를 실행하려 합니다. <script> 태그, onerror 같은 이벤트 속성, javascript: 주소가 있습니다.",
        "태그나 단어는 있지만 스크립트가 실행될 모양이 아닙니다.",
        OTHER,
    ),
    "path": (
        "경로 조작 공격",
        "../나 null byte(%00)로 정해진 폴더 밖의 파일을 읽으려 합니다.",
        "상대 경로로 된 평범한 주소일 수도 있습니다.",
        OTHER,
    ),
    "file": (
        "민감 파일 탐색",
        "밖에 내놓을 일이 없는 파일을 주소로 바로 부릅니다. 버전 관리 폴더, 자격 증명, 환경 설정이 그렇습니다.",
        f"공개해도 되는 파일일 수 있습니다. {UNUSED_NAMES}도 애매함입니다.",
        OTHER,
    ),
    "rfi": (
        "RFI 공격",
        "외부 스크립트를 불러오게 하려 합니다. .php나 .txt 파일의 주소 뒤에 ?가 붙어 있습니다. "
        "앞뒤의 글이 문의처럼 읽혀도 맞음입니다.",
        ".php나 .txt 주소에 ?가 없거나, IP 주소 뒤에 경로가 없거나, 다른 경로가 ?로 끝나 무엇인지 알 수 없습니다.",
        OTHER,
    ),
    "ssrf": (
        "SSRF 공격",
        "서버가 안쪽 주소를 부르게 하려 합니다. 클라우드 메타데이터 주소이거나, 자기 자신의 서버나 DB를 관리하는 경로"
        "(/server-status, /actuator/heapdump, /_cat/indices 등)입니다.",
        "뒤에 경로가 없는 IP 주소처럼 무엇을 부르려는지 알 수 없습니다.",
        OTHER,
    ),
    "php": (
        "PHP 코드 주입 공격",
        "서버가 PHP 코드로 실행하게 하려 합니다. PHP 태그, 함수 호출, php:// 주소, 직렬화된 객체가 있습니다.",
        CODE,
        OTHER,
    ),
    "nodejs": (
        "Node.js 코드 주입 공격",
        "서버가 JavaScript 코드로 실행하게 하려 합니다. require나 process로 명령을 부르거나, __proto__나 constructor를 "
        "거쳐 prototype을 바꾸거나, 끝나지 않는 반복문으로 서버를 멈추게 합니다.",
        CODE,
        OTHER,
    ),
    "ssti": (
        "템플릿 주입 공격",
        "템플릿 문법으로 서버가 식을 계산하게 하려 합니다. {{ }}, ${ }, #{ }, <% %>, <%= %>나 #set, <#assign> 같은 "
        "지시문 안에 계산할 식이 있습니다.",
        "템플릿 기호만 있고 계산할 식이 없습니다.",
        OTHER,
    ),
    "java": (
        "Java 코드 주입 공격",
        "서버가 Java 코드로 실행하게 하려 합니다. Runtime, ProcessBuilder 호출, JNDI 주소, 직렬화된 객체가 있습니다.",
        CODE,
        OTHER,
    ),
    "xxe": (
        "XXE 공격",
        "XML이 외부 자료를 불러오게 하려 합니다. ENTITY, DOCTYPE, XInclude로 파일이나 주소를 가리킵니다.",
        "외부 자료를 가리키지 않는 평범한 XML 선언일 수 있습니다.",
        OTHER,
    ),
    "benign": (
        "정상 요청",
        "사이트를 평범하게 쓰다 생긴 요청입니다. 공격에 쓰는 단어나 기호가 우연히 들어 있거나, "
        "화면이 부르는 파일의 이름이 민감 파일과 비슷합니다(/assets/js/forgot.password.js).",
        f"공격인지 정상인지 알 수 없습니다. {UNUSED_NAMES}이 그렇습니다. 값에 든 주소가 ?가 없는 .php나 .txt이거나, "
        "뒤에 경로가 없는 IP 주소이거나, 관리 화면으로도 읽히는 것도 애매함입니다.",
        "공격으로 보입니다. 값에 든 .php나 .txt 주소 뒤에 ?가 붙은 것도 틀림입니다.",
    ),
}
MESSAGE = re.compile(r'\[msg "([^"]*)"\]')
FOUND = re.compile(
    r"(?:Matched Data: )?(?P<part>.*?) found within (?P<where>[A-Z_]+(?::.*?)?): (?P<value>.*)", re.DOTALL
)
# 분류(제어, 서식, 줄 나눔 등)로는 걸러지지 않지만 화면에 보이지 않는 글자
FILLERS = "\u034f\u115f\u1160\u3164\uffa0"

type Row = dict[str, Any]


def visible(text: str) -> str:
    """보이지 않거나 글의 방향을 바꾸는 글자를 풀어 쓴다. 그대로 두면 읽는 사람이 놓친다."""

    def spelled(char: str) -> str:
        code = ord(char)
        code = code - 0xDC00 if 0xDC80 <= code <= 0xDCFF else code  # UTF-8이 아닌 바이트
        return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"

    hidden = {
        char
        for char in set(text) - {"\n", "\t"}
        if char in FILLERS or unicodedata.category(char) in ("Cc", "Cf", "Cs", "Zl", "Zp")
    }
    return text.translate({ord(char): spelled(char) for char in hidden})


def flatten(value: object, name: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, dict) and value:
        for key, inner in value.items():
            yield from flatten(inner, f"{name}.{key}" if name else str(key))
    elif isinstance(value, list) and value:
        for number, inner in enumerate(value):
            yield from flatten(inner, f"{name}[{number}]")
    else:
        yield name, value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def pairs_of(text: str) -> list[tuple[str, str]]:
    if "=" not in text:
        return [("", unquote_plus(text, errors="backslashreplace"))] if text else []
    return parse_qsl(text, keep_blank_values=True, errors="backslashreplace")


def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """이름이 겹치는 JSON은 나누지 않는다. dict로 만들면 앞의 값이 사라진다."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("이름이 겹친다")
    return found


def fields_of(request: Row) -> list[list[str]]:
    """사람이 읽을 요청. [자리, 이름, 값]이고 값은 한 번만 푼다. 푼 것이 의심스러우면 원문을 본다."""
    path, _, query = request["uri"].partition("?")
    fields = [("경로", "", unquote(path, errors="backslashreplace"))]
    fields += [("쿼리", name, value) for name, value in pairs_of(query)]
    if body := request["body"]:
        found = [("", body)]
        if body.lstrip()[:1] in ("{", "["):
            with contextlib.suppress(ValueError, RecursionError):  # 나눌 수 없으면 통째로 보여 준다.
                found = list(flatten(json.loads(body, object_pairs_hook=once)))
        elif "x-www-form-urlencoded" in request["contentType"] and not body.lstrip().startswith("<"):
            found = pairs_of(body)
        fields += [("헤더", "Content-Type", request["contentType"])]
        fields += [("본문", name, value) for name, value in found]
    return [[place, visible(name), visible(value)] for place, name, value in fields]


def hits_of(line: str) -> list[Row]:
    """규칙에 걸린 부분. 차단 로그의 것을 쓴다. 모델에는 관측이나 차단 하나를 주는데 차단 쪽이 더 적게 보인다."""
    data = run.golden.read_log(line)[1]["matchedData"]  # 걸린 부분이 적힌 규칙만, 로그에 적힌 순서대로 있다.
    hits = []
    for message in json.loads(line)["messages"]:
        text = message["error_message"]
        rule, title = run.golden.RULE_ID.findall(text)[-1], MESSAGE.search(text)
        if run.golden.rule_kind(rule) == "none":
            continue
        held = data.pop(0)["text"] if data and data[0]["ruleId"] == rule else ""
        found = FOUND.fullmatch(held)
        part, where, value = found.groups() if found else ("", "", held.removeprefix("Matched Data: "))
        shown = {"part": visible(part), "where": visible(where), "value": visible(value)}
        hits.append({"rule": rule, "message": title[1] if title else "", **shown})
    return hits


def read_gz(path: Path) -> list[str]:
    with gzip.open(path, "rt", encoding="utf-8", errors="surrogateescape", newline="\n") as file:
        return [line for line in file.read().split("\n") if line]


def sheet(folder: Path) -> Row:
    """화면에 넣을 자료. 답은 묶음마다 읽은 순서대로 적으므로, 어느 결과로 만들었는지(run)를 함께 둔다."""
    written = (folder / "candidates.jsonl").read_bytes()
    candidates = [json.loads(line) for line in written.decode().splitlines()]
    requests = {row["testId"]: row for row in map(json.loads, read_gz(folder / "requests.jsonl.gz"))}
    logs = {run.golden.read_log(line)[0]: line for line in read_gz(folder / "block.jsonl.gz")}
    items: dict[str, list[Row]] = {name: [] for name in BUCKETS}
    for row in candidates:
        request = requests[row["testId"]]
        text = f"{request['method']} {request['uri']}\n{request['body']}"
        mine = items[row["bucket"]]
        if run.sources.digest(text) != row["requestSha256"] or row["order"] != len(mine) + 1:
            sys.exit(f"후보와 요청이 맞지 않는다: {row['testId']}")
        mine.append(
            {
                "kind": "benign" if row["bucket"] == "benign" else row["kind"],
                "from": f"{row['source']} · {row['place']}",
                "method": request["method"],
                "fields": fields_of(request),
                "hits": hits_of(logs[row["testId"]]),
                "raw": visible(text),
            }
        )
    return {
        "run": hashlib.sha256(written).hexdigest(),
        "guide": GUIDE,
        "asked": run.sources.digest(json.dumps(KINDS, ensure_ascii=False)),  # 문구가 바뀌면 답을 이어받지 않는다.
        "kinds": KINDS,
        "buckets": [
            {"name": name, "title": title, "target": run.BUCKETS[name][0], "items": items[name]}
            for name, title in BUCKETS.items()
        ],
    }


def drawn(rows: list[Row], seed: str) -> list[Row]:
    return sorted(rows, key=lambda row: run.sources.digest(f"{seed}:{row['testId']}"))


def review(folder: Path, first: Path, second: Path, missing_asked: bool = False) -> tuple[Row, str]:
    """화면에 넣을 자료와 고른 목록. 두 판정과, 갈린 것인지 표본인지는 목록에만 적고 화면에는 넣지 않는다."""
    data = sheet(folder)
    judged = [json.loads(path.read_text(encoding="utf-8")) for path in (first, second)]
    if any((one["run"], one["guide"]) != (data["run"], data["guide"]) for one in judged):
        sys.exit("다른 후보나 기준서로 답한 판정이다")
    # 지금 문구와 같을 필요는 없다. 옛 문구로 갈린 것을 고친 문구로 다시 볼 수 있다.
    wording = {one.get("asked") for one in judged}
    if len(wording) > 1:
        sys.exit("두 판정의 기준 문구가 서로 다르다. 답이 갈린 것이 문구 때문일 수 있다")
    if None in wording and not missing_asked:
        sys.exit("기준 문구의 해시가 없는 판정이다. 같은 문구로 답한 것이 확실하면 --allow-missing-asked를 붙인다")
    one, two = (found["answers"] for found in judged)
    disputed: list[Row] = []
    agreed: list[Row] = []
    for line in (folder / "candidates.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        bucket, order = row["bucket"], row["order"]
        if bucket not in one or bucket not in two:  # 한 번만 판정한 묶음
            continue
        if len(one[bucket]) != len(two[bucket]):
            sys.exit(f"두 판정의 건수가 다르다: {bucket}")
        if order > len(one[bucket]):
            continue
        right = [answers[bucket][order - 1] == "y" for answers in (one, two)]
        if any(right):
            (agreed if all(right) else disputed).append(
                {key: row[key] for key in ("bucket", "order", "testId", "kind")}
            )
    chosen = [{**row, "why": "disputed"} for row in disputed]
    chosen += [{**row, "why": "sample"} for row in drawn(agreed, SEED)[:SAMPLED]]
    # 표본을 뽑은 순서를 그대로 쓰면 표본이 앞에 몰린다. 유형끼리는 모아 기준을 덜 바꿔 읽게 한다.
    names, kinds = list(BUCKETS), list(KINDS)
    chosen = sorted(
        drawn(chosen, f"{SEED}-shuffle"), key=lambda row: (names.index(row["bucket"]), kinds.index(row["kind"]))
    )
    listed = {
        "candidates": data["run"],
        "judged": [hashlib.sha256(path.read_bytes()).hexdigest() for path in (first, second)],
        "seed": SEED,
        "agreed": len(agreed),
        "kinds": KINDS,
        "rows": chosen,
    }
    written = json.dumps(listed, ensure_ascii=False, indent=1) + "\n"
    buckets = []
    for bucket in data["buckets"]:
        items = [bucket["items"][row["order"] - 1] for row in chosen if row["bucket"] == bucket["name"]]
        if items:
            buckets.append({**bucket, "target": None, "items": items})
    return {**data, "run": hashlib.sha256(written.encode()).hexdigest(), "buckets": buckets}, written


def page(template: str, data: Row) -> str:
    """값을 글자로만 넣고, 우리 스크립트 말고는 실행도 접속도 하지 못하게 한다."""
    script = template.split("<script>")[1].split("</script>")[0]
    allowed = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    text = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    return template.replace("SCRIPT_HASH", allowed).replace('"DATA"', text)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path, help="just external-send의 결과 폴더")
    parser.add_argument("--judged", type=Path, nargs=2, metavar="답.json", help="따로 판정한 답 둘")
    parser.add_argument(
        "--allow-missing-asked", action="store_true", help="두 판정에 모두 기준 문구의 해시가 없어도 받는다"
    )
    args = parser.parse_args()
    folder = args.judged[0].parent if args.judged else args.folder
    run.outside_git(folder)
    template = (HERE / "labels.html").read_text(encoding="utf-8")
    if args.judged:
        first, second = args.judged
        data, listed = review(args.folder, first, second, missing_asked=args.allow_missing_asked)
        kept = folder / "review.json"
        if kept.exists() and kept.read_text(encoding="utf-8") != listed:
            sys.exit(f"내용이 다른 목록이 이미 있다. 답한 것이 있으면 그 목록이 있어야 되돌린다: {kept}")
        kept.write_text(listed, encoding="utf-8", newline="\n")
        out = folder / "review" / "review.html"  # 두 판정이 있는 폴더를 열지 않고 답하게 한다.
        out.parent.mkdir(exist_ok=True)
    else:
        data, out = sheet(folder), folder / "labels.html"
    out.write_text(page(template, data), encoding="utf-8", newline="\n")
    for bucket in data["buckets"]:
        goal = f"목표 {bucket['target']}, " if bucket["target"] else ""
        print(f"{bucket['name']}: {goal}후보 {len(bucket['items'])}")
    print(f"브라우저로 연다: {out.resolve()}")


if __name__ == "__main__":
    main()
