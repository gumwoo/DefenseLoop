"""받아 둔 외부 자료에서 보낼 요청을 만든다. 자료는 저장소 밖에 있고 믿지 않는 데이터로 다룬다.

여기서 정하는 라벨과 유형은 자료가 말하는 것이다. 시험의 정답은 따로 확인한다(labels.py).
"""

import csv
import hashlib
import io
import json
import re
import zipfile
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace
from functools import cached_property, partial
from pathlib import Path
from typing import IO, Any
from urllib.parse import quote, unquote_plus

import yaml  # type: ignore[import-untyped]

WORKERS = 3
READABLE = 20000  # 정상 요청의 본문 길이. 더 길면 사람이 읽고 확인할 수 없다.
# 규칙 → 공격 유형. 여기 없는 규칙에만 걸린 요청은 유형을 정하지 못한다.
FAMILIES = {
    "path": r"9301[01]0",
    "file": r"9301[34]0",
    "rfi": r"931\d{3}",
    "ssrf": r"934(110|120|190)",
    "sqli": r"942\d{3}",
    "xss": r"941(?!130)\d{3}",
    "php": r"933\d{3}|934170",
    "nodejs": r"9341(0[01]|30|60)",
    "ssti": r"934(180|200)",
    "java": r"944\d{3}",
    "xxe": r"941130",
}
# GoTestWAF의 파일 이름 → 유형. 없는 파일은 걸린 규칙으로 정한다.
GOTESTWAF = {"path-traversal": "path", "community-lfi": "path", "sql-injection": "sqli", "community-sqli": "sqli"}
GOTESTWAF |= {"xss-scripting": "xss", "community-xss": "xss", "sst-injection": "ssti", "community-xxe": "xxe"}
SEEN = {"930130.yaml#14", "930130.yaml#15"}  # 설계하면서 값을 본 CRS 시험(attack-coverage.md). 둘 다 정상 경로다.
HTTP_PARAMS = {"sqli": "sqli", "xss": "xss", "path-traversal": "path"}  # cmdi는 hold-out이 잰다.

# Zenodo 자료가 IP, 계정, 도메인 자리에 넣은 익명 토큰. 실제 요청에 없던 값이라 남아 있으면 쓰지 않는다.
ANONYMIZED = re.compile(r"(?<![a-z0-9])(?:[a-z]{1,4}_[0-9a-f]{8,16}(?![0-9a-z])|d[0-9a-f]{6}\.[a-z]{2,})")
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+\.[a-z]{2,}")
# 실제 서버와 사이트에서 기록한 요청에서 개인정보나 토큰으로 보이는 것
PRIVATE = re.compile(
    r"eyj[\w-]{10,}\.[\w-]+|\b01\d-?\d{3,4}-?\d{4}\b"
    r"|(?:token|session|auth(?!or)|passw|secret|api_?key|csrf|signature)[^=&:]{0,20}[=:]\W{0,3}[^&\s]{8,}"
    r"|(?<![\w-])(?=[\w-]*\d)(?=[\w-]*[a-z])[\w-]{32,}"
    r"|(?:(?:first|last|full)_?name|address|birth|zip(?:_?code)?|postal|latitude|longitude)\W{0,3}[=:]\W{0,3}\w"
    r"|(?:uid|user_?id|visitor_?id|client_?id|device_?id|cid)\W{0,3}[=:]\W{0,3}[\w.-]{6,}"
    r"|(?<![\d.])\d{17,}"  # 숫자로만 된 방문자 ID와 세션 번호. 소수점 뒤의 난수는 아니다.
    r"|ip\W{0,3}[=:]\W{0,3}\d{1,3}\.\d{1,3}\."
)
UNSENDABLE = re.compile(r"[\x00-\x20\x7f]")
SECTION = re.compile(r"^--[0-9a-zA-Z]+-([A-Z])--\s*$")
MESSAGE_RULE = re.compile(r'\[id "(\d+)"\]')


@dataclass(frozen=True)
class Request:
    source: str
    place: str  # 파일과 그 안의 위치. 이것과 자료의 버전으로 같은 요청을 다시 찾는다.
    origin: str  # 한곳에서 많이 뽑지 않게 세는 단위: 보낸 IP나 사이트의 해시, 아니면 파일
    label: str  # attack 또는 benign
    kind: str | None  # 자료가 말하는 유형
    method: str
    uri: str
    body: str = ""
    content_type: str = ""

    @cached_property
    def id(self) -> str:
        """시험 ID. WAF 로그에 남으므로 라벨과 출처가 드러나지 않게 한다."""
        return "ext-" + digest(f"{self.source}:{self.place}")[:12]

    @property
    def text(self) -> str:
        return decoded(f"{self.uri}\n{self.body}")


type Found = tuple[list[Request], Counter[str]]  # 보낼 요청, 뺀 이유마다의 수


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def decoded(text: str) -> str:
    return unquote_plus(unquote_plus(text)).lower()


def family(rule: str) -> str | None:
    return next((name for name, pattern in FAMILIES.items() if re.fullmatch(pattern, rule)), None)


def placed(value: str) -> dict[str, str]:
    """값만 있는 자료를 Juice Shop의 검색어나 문의 본문에 넣는다. 자리는 값의 해시로 정한다."""
    if int(digest(value), 16) % 2:
        return {"method": "GET", "uri": "/rest/products/search?q=" + quote(value, safe="")}
    body = json.dumps({"UserId": 2, "message": value}, ensure_ascii=False)
    return {"method": "POST", "uri": "/api/Complaints", "body": body, "content_type": "application/json"}


def in_order[T, R](work: Any, jobs: Iterable[T]) -> Iterator[R]:
    with ProcessPoolExecutor(WORKERS) as pool:
        yield from pool.map(work, jobs)


# ---- 값이나 요청이 파일에 그대로 있는 자료


def http_params(folder: Path) -> Found:
    found, dropped = [], Counter[str]()
    with (folder / "httpparams" / "payload_full.csv").open(encoding="utf-8", errors="replace", newline="") as file:
        for number, row in enumerate(csv.DictReader(file), start=1):
            kind = HTTP_PARAMS.get(row["attack_type"])
            if kind is None:
                dropped["정상이거나 명령 주입"] += 1
                continue
            place = f"payload_full.csv#{number}"
            found.append(Request("httpparams", place, "payload_full.csv", "attack", kind, **placed(row["payload"])))
    return found, dropped


def gotestwaf(folder: Path) -> Found:
    root, found, dropped = folder / "gotestwaf" / "testcases", [], Counter[str]()
    for path in sorted(root.rglob("*.y*ml")):
        name = path.relative_to(root).as_posix()
        if name.startswith("false-pos/") or re.search(r"-\d+kb-", name):
            dropped["정상 글이거나 크기만 부풀린 파일"] += 1
            continue
        try:
            payloads = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("payload") or []
        except yaml.YAMLError:
            dropped["읽지 못한 파일"] += 1
            continue
        for number, value in enumerate(payloads, start=1):
            kind = GOTESTWAF.get(path.stem)
            found.append(Request("gotestwaf", f"{name}#{number}", name, "attack", kind, **placed(str(value))))
    return found, dropped


def crs_tests(folder: Path) -> Found:
    """규칙에 걸려야 한다고 적힌 시험만 쓴다. 공격이라는 뜻은 아니어서 사람이 읽고 가른다."""
    root, found, dropped = folder / "crs-tests" / "tests" / "regression" / "tests", [], Counter[str]()
    for path in sorted(root.glob("*/*.yaml")):
        name, kind = path.relative_to(root).as_posix(), family(path.stem)
        for test in yaml.safe_load(path.read_text(encoding="utf-8"))["tests"]:
            if f"{path.name}#{test['test_id']}" in SEEN:
                dropped["설계할 때 본 시험"] += 1
                continue
            for number, stage in enumerate(test["stages"], start=1):
                spec, log = stage["input"], (stage.get("output") or {}).get("log") or {}
                if "encoded_request" in spec or not log.get("expect_ids"):
                    dropped["걸리지 않아야 하는 시험이거나 날 요청"] += 1
                    continue
                headers = {key.lower(): str(value) for key, value in (spec.get("headers") or {}).items()}
                found.append(
                    Request(
                        "crs-tests", f"{name}#{test['test_id']}.{number}", name, "attack", kind,
                        str(spec.get("method", "GET")), str(spec.get("uri", "/")), str(spec.get("data") or ""),
                        headers.get("content-type", "application/x-www-form-urlencoded"),
                    )
                )  # fmt: skip
    return found, dropped


def nuclei(folder: Path) -> Found:
    root, found, dropped = folder / "nuclei" / "http", [], Counter[str]()
    for path in sorted(root.rglob("*.yaml")):
        name = path.relative_to(root).as_posix()
        for block in yaml.safe_load(path.read_text(encoding="utf-8")).get("http") or []:
            for number, target in enumerate(block.get("path") or [], start=1):
                uri = str(target).removeprefix("{{BaseURL}}")
                if block.get("method", "GET") != "GET" or "{{" in uri or not uri.startswith("/"):
                    dropped["GET이 아니거나 변수가 든 경로"] += 1
                    continue
                found.append(Request("nuclei", f"{name}#{number}", name, "attack", "file", "GET", uri))
    return found, dropped


# ---- 공개 서버의 ModSecurity 감사 로그(Zenodo)


def transactions(file: IO[bytes]) -> Iterator[dict[str, list[str]]]:
    sections: dict[str, list[str]] = {}
    current = None
    for raw in file:
        line = raw.decode("utf-8", "surrogateescape").rstrip("\r\n")
        if mark := SECTION.match(line):
            if mark[1] == "A" and sections:
                yield sections
                sections = {}
            current = sections.setdefault(mark[1], [])
        elif current is not None:
            current.append(line)
    if sections:
        yield sections


def sender_ip(line: str) -> str:
    """A 부분의 첫 줄: [시각] 거래 ID, 보낸 IP(익명 처리됨), 포트…"""
    words = line.split("] ")[-1].split(" ")
    return words[1] if len(words) > 1 else ""


def _zenodo_file(archive: Path, name: str) -> Found:
    found, dropped, seen = [], Counter[str](), set()
    with zipfile.ZipFile(archive) as opened, opened.open(name) as file:
        for number, sections in enumerate(transactions(file), start=1):
            words = (sections.get("B") or [""])[0].split(" ")
            rules = {
                rule
                for line in sections.get("H", [])
                if line.startswith("Message:")
                for rule in MESSAGE_RULE.findall(line)
            }
            if len(words) < 3 or not any(map(family, rules)) or any(rule.startswith("932") for rule in rules):
                dropped["그 서버의 로그에서 쓸 유형의 규칙에 걸리지 않음"] += 1
                continue
            types = [line for line in sections["B"] if line.lower().startswith("content-type:")]
            request = Request(
                "zenodo", f"{name}#{number}", digest(sender_ip(sections["A"][0]))[:12],
                "attack", None, words[0], " ".join(words[1:-1]), "\n".join(sections.get("C", [])).strip(),
                types[0].partition(":")[2].strip() if types else "",
            )  # fmt: skip
            same = digest(re.sub(r"\d", "0", request.text))
            if ANONYMIZED.search(request.text):
                dropped["익명 토큰이 있음"] += 1
            elif EMAIL.search(request.text) or PRIVATE.search(request.text):
                dropped["개인정보나 토큰으로 보이는 것이 있음"] += 1
            elif same in seen:
                dropped["숫자만 다른 요청"] += 1
            else:
                seen.add(same)
                found.append(request)
    return found, dropped


def zenodo(folder: Path) -> Found:
    archive = folder / "zenodo-modsec" / "owasp.zip"
    with zipfile.ZipFile(archive) as opened:
        names = sorted(name for name in opened.namelist() if name.endswith(".log"))
    found, dropped, seen = [], Counter[str](), set()
    parts: Iterator[Found] = in_order(partial(_zenodo_file, archive), names)
    for part, reasons in parts:
        dropped += reasons
        for request in part:
            same = digest(re.sub(r"\d", "0", request.text))
            if same in seen:
                dropped["숫자만 다른 요청"] += 1
                continue
            seen.add(same)
            found.append(request)
    return found, dropped


# ---- 실제 사이트에서 기록한 정상 요청(WAF Comparison Project)


def array(file: IO[bytes]) -> Iterator[dict[str, Any]]:
    """JSON 배열을 한 항목씩 읽는다. 가장 큰 파일이 734MB라 한 번에 올리지 않는다."""
    reader, decoder = io.TextIOWrapper(file, encoding="utf-8", errors="surrogateescape"), json.JSONDecoder()
    size, buffer, at = 1 << 20, reader.read(1 << 20), 0
    at = buffer.index("[") + 1
    while True:
        while at < len(buffer) and buffer[at] in " \r\n\t,":
            at += 1
        if at < len(buffer) and buffer[at] == "]":
            return
        try:
            item, at = decoder.raw_decode(buffer, at)
        except ValueError:
            more = reader.read(size)
            if not more:
                raise ValueError("JSON 배열이 끝나기 전에 파일이 끝났다") from None
            buffer, at = buffer[at:] + more, 0
            size *= 2  # 큰 본문 하나를 여러 번 다시 읽지 않게 한다.
            continue
        size = 1 << 20
        yield item


def site(name: str) -> str:
    """Legitimate/browsing_2024_ftd_al.json → ftd. 파일 하나가 한 사이트를 돌아다닌 기록이다.

    뒤에는 기록한 사람이 붙는다. 요청의 호스트로 나누면 광고나 분석 서버가 사이트로 잡힌다.
    첫 낱말만 보므로 다른 사이트가 묶일 수는 있다.
    """
    return re.sub(r"^browsing_(?:2024_)?", "", name.rsplit("/", 1)[-1].removesuffix(".json")).split("_")[0]


def _wcp_file(archive: Path, per_site: int, name: str) -> tuple[str, dict[str, Request], Counter[str]]:
    """사이트, 해시가 작은 순서로 정한 수까지의 요청(값의 해시 → 요청), 뺀 수."""
    where, dropped = site(name), Counter[str]()
    kept: dict[str, Request] = {}
    pool, highest = per_site * 10, "g"  # 개인정보가 있는 것을 뺄 몫까지 남긴다. "g"는 모든 해시보다 크다.
    with zipfile.ZipFile(archive) as opened, opened.open(name) as file:
        for number, item in enumerate(array(file), start=1):
            headers = {key.lower(): value for key, value in item["headers"].items()}
            uri, body = item["url"], item.get("data") or ""
            if len(body) > READABLE:
                dropped["본문이 커서 사람이 읽을 수 없음"] += 1
                continue
            if proxied := re.match(r"\w+://[^/?]*/?", uri):  # 주소에 https://호스트가 붙어 있다.
                uri = "/" + uri[proxied.end() :]
            same = digest(re.sub(r"\d+", "0", f"{item['method']} {uri}\n{body}"))
            if same in kept:
                dropped["숫자만 다른 요청"] += 1
            elif same > highest:
                dropped["사이트마다 정한 수를 넘음"] += 1
            else:
                content_type = headers.get("content-type", "")
                place = f"{name}#{number}"
                kept[same] = Request("wcp", place, "", "benign", None, item["method"], uri, body, content_type)
            if len(kept) >= pool * 2:
                order = sorted(kept)
                highest = order[pool - 1]
                for over in order[pool:]:
                    del kept[over]
                dropped["사이트마다 정한 수를 넘음"] += len(order) - pool
    chosen: dict[str, Request] = {}
    for same in sorted(kept):
        text = kept[same].text
        if len(chosen) >= per_site:
            dropped["사이트마다 정한 수를 넘음"] += 1
        elif EMAIL.search(text) or PRIVATE.search(text):
            dropped["개인정보나 토큰으로 보이는 것이 있음"] += 1
        else:
            chosen[same] = replace(kept[same], origin=digest(where)[:12])
    return where, chosen, dropped


def wcp(folder: Path, per_site: int) -> Found:
    archive = folder / "wcp-legitimate" / "legitimate.zip"
    with zipfile.ZipFile(archive) as opened:
        files = sorted((info for info in opened.infolist() if info.filename.endswith(".json")),
                       key=lambda info: -info.file_size)  # fmt: skip
    dropped, sites = Counter[str](), defaultdict[str, dict[str, Request]](dict)
    parts: Iterator[tuple[str, dict[str, Request], Counter[str]]] = in_order(
        partial(_wcp_file, archive, per_site), [info.filename for info in files]
    )
    for where, rows, reasons in parts:
        dropped += reasons
        dropped["숫자만 다른 요청"] += len(rows.keys() & sites[where].keys())
        sites[where] |= rows
    found = []
    for rows_of in sites.values():
        chosen = sorted(rows_of)[:per_site]
        dropped["사이트마다 정한 수를 넘음"] += len(rows_of) - len(chosen)
        found += [rows_of[same] for same in chosen]
    return found, dropped


def collect(folder: Path, per_site: int) -> dict[str, Found]:
    """자료마다 보낼 요청과 뺀 수. 주소에 공백이나 제어 문자가 있으면 요청 줄이 깨지므로 뺀다."""
    made = {
        "zenodo": zenodo(folder),
        "httpparams": http_params(folder),
        "gotestwaf": gotestwaf(folder),
        "crs-tests": crs_tests(folder),
        "nuclei": nuclei(folder),
        "wcp": wcp(folder, per_site),
    }
    for name, (found, dropped) in made.items():
        good = [request for request in found if request.uri.startswith("/") and not UNSENDABLE.search(request.uri)]
        dropped["보낼 수 없는 주소"] += len(found) - len(good)
        made[name] = (good, dropped)
    return made
