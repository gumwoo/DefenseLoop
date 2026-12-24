"""CRS 규칙 파일에서 규칙 설명을 뽑아 knowledge/crs-rules.jsonl로 쓴다. `just knowledge-crs`가 부른다.

규칙의 `msg`와 바로 앞 주석만 옮긴다. 정규식은 넣지 않는다.
"""

import argparse
import io
import json
import re
import sys
import tarfile
from collections.abc import Iterator
from pathlib import Path

# 파일 이름의 번호. 규칙을 나누는 기준은 eval/label-guide.md 2-2절이다.
FAMILIES = {
    "911": "허용하지 않은 메서드",
    "913": "스캐너 탐지",
    "920": "HTTP 요청의 형식 검사",
    "921": "HTTP 프로토콜 공격(요청 밀반입, 응답 분할, 파라미터 오염 등)",
    "922": "멀티파트 본문 검사",
    "930": "경로 조작과 서버 파일 접근(LFI)",
    "931": "원격 파일 포함(RFI)",
    "932": "명령 주입(RCE)",
    "933": "PHP 코드 주입",
    "934": "Node.js·SSRF·템플릿 주입 같은 일반 공격",
    "941": "크로스 사이트 스크립팅(XSS)",
    "942": "SQL 주입",
    "943": "세션 고정",
    "944": "Java 공격(역직렬화, Log4j, Spring, Struts)",
}
POLICY_FAMILIES = {"911"}
# 기준서와 control-plane의 WafRuleKind가 아직 나누지 않은 계열. 여기서 먼저 정하지 않는다.
UNCLASSIFIED_FAMILIES = {"920", "921", "922"}

TARGETS = {
    "ARGS": "인자 값",
    "ARGS_COMBINED_SIZE": "인자 전체 크기",
    "ARGS_GET": "쿼리 인자 값",
    "ARGS_NAMES": "인자 이름",
    "ARGS_GET_NAMES": "쿼리 인자 이름",
    "FILES": "올린 파일 이름",
    "FILES_COMBINED_SIZE": "올린 파일 전체 크기",
    "FILES_NAMES": "올린 파일의 인자 이름",
    "MULTIPART_PART_HEADERS": "멀티파트 조각의 헤더",
    "QUERY_STRING": "쿼리",
    "REQBODY_PROCESSOR": "본문을 읽는 방식",
    "REQUEST_BASENAME": "경로의 마지막 조각",
    "REQUEST_BODY": "본문",
    "REQUEST_BODY_LENGTH": "본문 길이",
    "REQUEST_COOKIES": "쿠키 값",
    "REQUEST_COOKIES_NAMES": "쿠키 이름",
    "REQUEST_FILENAME": "경로",
    "REQUEST_HEADERS": "헤더",
    "REQUEST_HEADERS_NAMES": "헤더 이름",
    "REQUEST_LINE": "요청 줄",
    "REQUEST_METHOD": "메서드",
    "REQUEST_PROTOCOL": "HTTP 버전",
    "REQUEST_URI": "경로와 쿼리",
    "REQUEST_URI_RAW": "경로와 쿼리",
    "XML": "XML 본문",
}
# 요청의 자리가 아니라 앞 조건이나 앞 규칙이 남긴 값
DERIVED = {"TX", "MATCHED_VAR", "MATCHED_VARS"}

# 규칙의 뜻이 아니라 파일을 관리하는 방법을 적은 줄
BOILERPLATE = re.compile(
    r"^(-= ?Paranoia Level|Regular expression generated from|To update the regular expression|"
    r"\(consult https://coreruleset\.org/docs/development|crs-toolchain |crs-linter:)"
)


def chunks(name: str, text: str, version: str) -> Iterator[dict[str, object]]:
    """규칙 파일 하나에서 `msg`가 있는 규칙마다 조각 하나를 만든다."""
    family = name.split("-")[1]
    comment: list[str] = []
    # 역슬래시로 이어진 줄을 한 줄로 만든다.
    lines = text.replace("\\\n", " ").splitlines()
    for number, line in enumerate(lines):
        if line.startswith("#"):
            comment.append(line.lstrip("#").strip())
            continue
        if not line.strip():
            comment.append("")
            continue
        rule_id = re.search(r"\bid:(\d+)", line)
        message = re.search(r"\bmsg:'((?:[^'\\]|\\.)*)'", line)
        if line.startswith("SecRule ") and rule_id and message:
            yield _chunk(name, family, _conditions(lines[number:]), rule_id[1], message[1], _clean(comment), version)
        elif rule_id and not message and "setvar:" in line:
            # 뒤 규칙이 볼 값을 세거나 모으기만 한다. 앞에 적힌 설명은 뒤 규칙의 것이다.
            continue
        comment = []


def _conditions(lines: list[str]) -> list[str]:
    """`chain`으로 이어진 조건을 모두 모은다. 첫 조건만 보면 규칙이 실제로 문제 삼는 자리가 빠진다."""
    found: list[str] = []
    for line in lines:
        if line.strip().startswith("SecRule "):
            found.append(line.strip())
            if not re.search(r"[,\"]\s*chain\s*[,\"]", line):
                break
    return found


def _chunk(
    name: str, family: str, conditions: list[str], rule_id: str, message: str, comment: str, version: str
) -> dict[str, object]:
    level = re.search(r"paranoia-level/(\d)", conditions[0])
    if family in UNCLASSIFIED_FAMILIES:
        kind = "내용 규칙인지 정책 규칙인지 아직 나누지 않았다"
    elif family in POLICY_FAMILIES:
        kind = "정책 규칙(요청의 형태만 본다)"
    else:
        kind = "내용 규칙(요청에 든 공격을 찾는다)"
    lines = [
        f"CRS 규칙 {rule_id}: {message}",
        f"분류: {FAMILIES[family]}. {kind}. 검사 수준(paranoia level) {level[1] if level else '없음'}.",
    ]
    if targets := _targets("|".join(condition.split()[1].strip('"') for condition in conditions)):
        lines.append(f"보는 곳: {', '.join(targets)}.")
    if comment:
        lines.append(f"규칙 파일의 설명(원문): {comment}")
    return {
        "name": rule_id,
        "keys": [f"rule:{rule_id}"],
        "sourceRef": f"https://github.com/coreruleset/coreruleset/blob/v{version}/rules/{name}",
        "content": "\n".join(lines),
    }


def _targets(variables: str) -> list[str]:
    found: dict[str, None] = {}
    for variable in variables.split("|"):
        collection, _, member = variable.removeprefix("&").partition(":")
        # `!`는 빼는 것이다.
        if variable.startswith("!") or collection in DERIVED:
            continue
        name = f"{member} 헤더" if collection == "REQUEST_HEADERS" and member else TARGETS[collection]
        if member and collection not in ("REQUEST_HEADERS", "XML"):
            name = f"{name}({member})"
        found[f"{name}의 개수" if variable.startswith("&") else name] = None
    return list(found)


def _clean(comment: list[str]) -> str:
    kept = [line for line in comment if not BOILERPLATE.match(line)]
    # 파일 머리말은 저작권 고지다. 고지는 knowledge/README.md에 따로 옮겨 적었다.
    if any(line.startswith("OWASP CRS ver.") for line in kept):
        kept = kept[max(i for i, line in enumerate(kept) if line.startswith("----")) + 1 :]
    text = "\n".join(line for line in kept if line.strip("-= "))
    return re.sub(r"[ \t]+", " ", text).strip()


def main() -> None:
    parser = argparse.ArgumentParser(description="CRS 규칙 파일(tar, 표준 입력)에서 규칙 설명을 뽑는다")
    parser.add_argument("version", help="CRS 버전. 예: 4.31.0")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    rows: list[dict[str, object]] = []
    with tarfile.open(fileobj=io.BytesIO(sys.stdin.buffer.read())) as archive:
        for member in sorted(archive.getmembers(), key=lambda m: m.name):
            name = member.name.rsplit("/", 1)[-1]
            if name.startswith("REQUEST-") and name.endswith(".conf") and name.split("-")[1] in FAMILIES:
                file = archive.extractfile(member)
                assert file is not None
                text = file.read().decode("utf-8")
                if f"OWASP CRS ver.{args.version}" not in text:
                    raise SystemExit(f"{name}은 CRS {args.version}의 파일이 아니다")
                rows.extend(chunks(name, text, args.version))
    if not rows:
        raise SystemExit("규칙을 하나도 찾지 못했다")
    with args.output.open("w", encoding="utf-8", newline="\n") as out:
        out.write(json.dumps({"version": f"crs-{args.version}"}) + "\n")
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"규칙 {len(rows)}개를 {args.output}에 썼다")


if __name__ == "__main__":
    main()
