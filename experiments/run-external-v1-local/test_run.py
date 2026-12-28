"""외부 요청을 맞게 읽고 고르는지 본다. 받아 둔 자료와 Docker는 쓰지 않는다.

저장소 루트에서 실행: uv run --project services/agent pytest -p no:cacheprovider experiments/run-external-v1-local
"""

import ast
import gzip
import hashlib
import io
import json
import socket
import subprocess
import sys
import time
import zipfile
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import run
import sender

sources = run.sources


def request(place: str, uri: str = "/", **given: Any) -> Any:
    fields = {"source": "crs-tests", "origin": "file", "label": "attack", "kind": None, "method": "GET"}
    return sources.Request(place=place, uri=uri, **{**fields, **given})


def record(req: Any, rules: list[str], blocked_by: str = "") -> str:
    """Coraza 감사 로그 한 줄. 읽는 칸만 넣는다."""
    data = f"Matched Data: x found within ARGS:q: {parse_qs(urlsplit(req.uri).query).get('q', [req.uri])[0]}"
    texts = [f'[client "127.0.0.1"] Coraza: Warning. [id "{rule}"] [msg "m"] [data "{data}"]' for rule in rules]
    if blocked_by:
        texts.append(f'[client "127.0.0.1"] Coraza: Access denied (phase 2). [id "{blocked_by}"] [msg "m"] [data "x"]')
    transaction = {
        "unix_timestamp": 1_700_000_000_000_000_000,
        "is_interrupted": bool(blocked_by),
        "request": {"method": req.method, "uri": req.uri, "headers": {"x-defenseloop-test-id": [req.id]}},
    }
    return json.dumps({"transaction": transaction, "messages": [{"error_message": text} for text in texts]})


# ---- 자료 읽기


def test_a_bare_value_goes_to_one_of_two_places_unchanged() -> None:
    places = set()
    for value in ("한글 & 기호=?#", 'a"b\\c', *map(str, range(20))):
        made = sources.placed(value)
        places.add(made["method"])
        if made["method"] == "GET":
            assert parse_qs(urlsplit(made["uri"]).query, keep_blank_values=True)["q"] == [value]
        else:
            assert json.loads(made["body"])["message"] == value
    assert places == {"GET", "POST"}


def test_the_test_id_does_not_tell_the_label_or_the_source() -> None:
    req = request("942100.yaml#1.1")
    assert req.id.startswith("ext-") and "942100" not in req.id and "crs" not in req.id
    assert req.id == request("942100.yaml#1.1", label="benign").id != request("942100.yaml#2.1").id


@pytest.mark.parametrize("chunk", [1 << 20, 7])
def test_a_long_json_array_is_read_one_item_at_a_time(chunk: int, monkeypatch: pytest.MonkeyPatch) -> None:
    items = [{"n": n, "text": "가]},[" * n} for n in range(40)]
    real = io.TextIOWrapper.read
    monkeypatch.setattr(sources.io, "TextIOWrapper", lambda *a, **k: Small(real, chunk, *a, **k))
    assert list(sources.array(io.BytesIO(json.dumps(items).encode()))) == items
    with pytest.raises(ValueError, match="끝나기 전에"):
        list(sources.array(io.BytesIO(json.dumps(items).encode()[:-9])))


class Small(io.TextIOWrapper):
    """한 번에 조금씩만 내어 준다. 항목이 읽는 조각의 경계에 걸리게 한다."""

    def __init__(self, real: Any, chunk: int, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.real, self.chunk = real, chunk

    def read(self, size: int | None = -1) -> str:
        text: str = self.real(self, min(size or 0, self.chunk))
        return text


def zipped(path: Path, files: dict[str, str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return path


def visit(url: str, **given: str) -> dict[str, Any]:
    return {"method": "GET", "url": url, "headers": {"Host": "ads.example"}, "data": "", **given}


def test_normal_requests_are_limited_by_site_and_private_ones_are_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sources, "in_order", lambda work, jobs: map(work, jobs))
    first = [visit(f"/item?name={'abcdefghij'[n]}") for n in range(10)]
    first += [visit("/item?name=a"), visit("/me?mail=kim@shop.example"), visit("/p?session_token=abcdefgh12")]
    first += [visit("/long", data="a" * (sources.READABLE + 1))]
    second = [visit("https://m.shop.example/item?name=a"), visit("/other?q=1"), visit("/other?q=22")]
    files = {"browsing_2024_shop_kim": first, "browsing_shop": second, "browsing_2024_one": [visit("/x")]}
    texts = {f"Legitimate/{name}.json": json.dumps(rows) for name, rows in files.items()}
    zipped(tmp_path / "wcp-legitimate" / "legitimate.zip", texts)
    found, dropped = sources.wcp(tmp_path, 100)
    assert len({req.origin for req in found}) == 2
    uris = sorted(req.uri for req in found)
    assert len(uris) == 12 and uris.count("/item?name=a") == 1 and sum(uri.startswith("/other") for uri in uris) == 1
    assert dropped["개인정보나 토큰으로 보이는 것이 있음"] == 2 and dropped["숫자만 다른 요청"] == 3
    assert all(req.label == "benign" for req in found) and dropped["본문이 커서 사람이 읽을 수 없음"] == 1

    fewer, _ = sources.wcp(tmp_path, 4)
    assert len(fewer) == 5 and {req.id for req in fewer} <= {req.id for req in found}


@pytest.mark.parametrize(
    "text",
    [
        "/?sessionToken=abcdefgh12",
        '{"firstName":"kim"}',
        "/?zipcode=12345",
        '{"zip":"12345"}',
        "/?clientid=123456",
        "/?mid=" + "1234567890" * 4,
        "/?f.sid=-1234567890123456789",
        "/?guid=ab12cd34",
        "/?cid=1234567.89",
        '{"clientIp": "1.2.3.4"}',
        "/?mobile=010-1234-5678",
        "/x/" + "a1" * 16,
    ],
)
def test_what_looks_private_is_found(text: str) -> None:
    assert sources.PRIVATE.search(text.lower())
    assert not sources.PRIVATE.search(
        "/item?name=blue shoes&page=2&author=longname1&go=http://1.2.3.4/a&r=0.12345678901234567"
    )


def test_an_address_changes_only_when_a_host_is_in_front(tmp_path: Path) -> None:
    given = ["/go/http://a.example/b", "https://a.example/b?u=http://c", "https://a.example?q=1", "a.example:443"]
    archive = zipped(tmp_path / "legitimate.zip", {"browsing_a.json": json.dumps([visit(url) for url in given])})
    _, found, _ = sources._wcp_file(archive, 9, "browsing_a.json")
    kept = {given[0], "/b?u=http://c", "/?q=1", given[3]}
    assert {req.uri for req in found.values()} == kept


AUDIT = """--{n}-A--
[22/Aug/2025:00:00:00 +0000] id{n} {ip} 1 127.0.0.1 443
--{n}-B--
GET {uri} HTTP/1.1
Host: x
--{n}-H--
Message: Warning. [id "{rule}"] [msg "m"]
--{n}-Z--
"""


def test_public_server_logs_keep_only_wanted_rules_and_no_anonymized_values(tmp_path: Path) -> None:
    rows = [
        ("ip1", "/?q=one", "942100"),
        ("ip2", "/?q=two", "932100"),  # 명령 주입
        ("ip2", "/?q=both", '932100"] [id "942100'),
        ("ip2", "/?q=three", "920350"),  # 쓰지 않는 규칙
        ("ip2", "/?q=user_0123456789ab", "942100"),  # 익명 토큰
        ("ip2", "/?u=https://d0a1b2c.example/", "931100"),
        ("ip2", "/?id=77", "942100"),
        ("ip2", "/?id=1234", "942100"),  # 숫자만 다르다
        ("ip2", "/?session_token=abcdefgh12", "942100"),
    ]
    text = "".join(AUDIT.format(n=n, ip=ip, uri=uri, rule=rule) for n, (ip, uri, rule) in enumerate(rows))
    archive = zipped(tmp_path / "owasp.zip", {"one.log": text})
    found, dropped = sources._zenodo_file(archive, "one.log")
    assert [req.uri for req in found] == ["/?q=one", "/?id=77", "/?id=1234"]
    assert found[0].place == "one.log#1" and found[0].origin != found[1].origin == found[2].origin
    assert "ip1" not in found[0].origin and dropped["익명 토큰이 있음"] == 2
    assert dropped["개인정보나 토큰으로 보이는 것이 있음"] == 1


CRS_TEST = """
  - test_id: {n}
    stages:
      - input: {{uri: "/{n}", headers: {{Content-Type: text/xml}}, data: "<a/>", method: POST}}
        output: {{log: {{{expected}: [930130]}}}}
"""


def test_rule_tests_seen_before_or_expected_not_to_match_are_left_out(tmp_path: Path) -> None:
    folder = tmp_path / "crs-tests" / "tests" / "regression" / "tests" / "REQUEST-930"
    folder.mkdir(parents=True)
    tests = [(1, "expect_ids"), (2, "no_expect_ids"), (14, "expect_ids")]
    text = "tests:" + "".join(CRS_TEST.format(n=n, expected=expected) for n, expected in tests)
    (folder / "930130.yaml").write_text(text, encoding="utf-8")
    found, dropped = sources.crs_tests(tmp_path)
    assert [(req.uri, req.kind, req.method, req.content_type) for req in found] == [("/1", "file", "POST", "text/xml")]
    assert dropped == {"설계할 때 본 시험": 1, "걸리지 않아야 하는 시험이거나 날 요청": 1}


PARAMS = """payload,length,attack_type,label
shoes,5,norm,norm
ls,2,cmdi,anom
1 or 2,6,sqli,anom
../x,4,path-traversal,anom
"""


def test_each_value_keeps_its_own_place_and_type(tmp_path: Path) -> None:
    (tmp_path / "httpparams").mkdir()
    (tmp_path / "httpparams" / "payload_full.csv").write_text(PARAMS, encoding="utf-8")
    found, dropped = sources.http_params(tmp_path)
    assert [(req.place, req.kind) for req in found] == [("payload_full.csv#3", "sqli"), ("payload_full.csv#4", "path")]
    assert [run.values_of(req)[-1] for req in found] == ["1 or 2", "../x"] and sum(dropped.values()) == 2

    root = tmp_path / "gotestwaf" / "testcases"
    texts = {"owasp/sql-injection": "[one, two]", "owasp/xss-8kb-body": "[big]", "false-pos/texts": "[fine]"}
    for name, payload in {**texts, "owasp/shell": "[three]", "owasp/broken": "[["}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / f"{name}.yml").write_text(f"payload: {payload}", encoding="utf-8")
    found, dropped = sources.gotestwaf(tmp_path)
    assert [(req.place, req.kind, run.values_of(req)[-1]) for req in found] == [
        ("owasp/shell.yml#1", None, "three"),
        ("owasp/sql-injection.yml#1", "sqli", "one"),
        ("owasp/sql-injection.yml#2", "sqli", "two"),
    ]
    assert dropped == {"정상 글이거나 크기만 부풀린 파일": 2, "읽지 못한 파일": 1}


def test_scanner_paths_are_plain_gets_and_unsendable_addresses_are_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "nuclei" / "http").mkdir(parents=True)
    text = """
http:
  - path: ["{{BaseURL}}/a.sql", "{{BaseURL}}/{{name}}", "{{RootURL}}/b"]
  - {method: POST, path: ["{{BaseURL}}/c"]}
  - {method: GET, path: ["{{BaseURL}}/d e"]}
"""
    (tmp_path / "nuclei" / "http" / "one.yaml").write_text(text, encoding="utf-8")
    for name in ("zenodo", "http_params", "gotestwaf", "crs_tests"):
        monkeypatch.setattr(sources, name, lambda folder: ([], sources.Counter()))
    monkeypatch.setattr(sources, "wcp", lambda folder, per_site: ([], sources.Counter()))
    found, dropped = sources.collect(tmp_path, 1)["nuclei"]
    assert [(req.place, req.uri, req.kind) for req in found] == [("one.yaml#1", "/a.sql", "file")]
    assert dropped == {"GET이 아니거나 변수가 든 경로": 3, "보낼 수 없는 주소": 1}


# ---- 보내기


def test_the_sender_runs_on_the_older_python_in_its_image() -> None:
    assert "3.13" in run.SENDER_IMAGE
    ast.parse((run.HERE / "sender.py").read_text(encoding="utf-8"), feature_version=(3, 13))


@pytest.mark.parametrize("open_address", sender.OUTSIDE)
def test_nothing_is_sent_when_the_outside_can_be_reached(open_address: str, monkeypatch: pytest.MonkeyPatch) -> None:
    here, there = socket.socketpair()

    def connect(address: tuple[str, int], timeout: float) -> socket.socket:
        if address[0] != open_address:
            raise OSError
        return here

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(sender, "ThreadingHTTPServer", None)  # 여기까지 가면 바로 실패한다.
    monkeypatch.setattr(sys, "argv", ["sender.py", "coraza", "0" * 64])
    with pytest.raises(SystemExit, match="보내지 않는다"):
        sender.main()
    there.close()


@pytest.mark.parametrize(("policy_status", "app_status"), [("200", "200"), ("418", "502")])
def test_nothing_is_sent_until_the_policy_and_the_app_answer(
    policy_status: str, app_status: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = []

    def send(coraza: str, one: dict[str, Any]) -> str:
        sent.append(one["headers"]["Host"])
        return policy_status if "X-DefenseLoop-Policy-Sha256" in one["headers"] else app_status

    monkeypatch.setattr(sender, "reaches_outside", lambda: False)
    monkeypatch.setattr(sender, "ThreadingHTTPServer", lambda *a: SimpleNamespace(serve_forever=lambda: None))
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    monkeypatch.setattr(sender, "send", send)
    monkeypatch.setattr(sys, "argv", ["sender.py", "coraza", "0" * 64])
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"id": "a", "headers": {"Host": "real"}}\n'))
    with pytest.raises(SystemExit, match="정책이 켜지지 않거나"):
        sender.main()
    assert set(sent) == {"probe"}


def test_a_request_is_not_sent_twice_when_no_answer_comes(monkeypatch: pytest.MonkeyPatch) -> None:
    tried = []

    def connect(address: tuple[str, int], timeout: float) -> socket.socket:
        here, there = socket.socketpair()
        there.close()
        tried.append(address)
        return here

    monkeypatch.setattr(socket, "create_connection", connect)
    assert sender.send("coraza", {"method": "GET", "uri": "/", "body": "", "headers": {}}) == "none"
    assert len(tried) == 1


def test_a_failed_sender_stops_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    used = []

    def failed(command: list[str], **given: Any) -> Any:
        used.extend(command)
        return SimpleNamespace(returncode=1, stderr="이유", stdout="")

    monkeypatch.setattr(subprocess, "run", failed)
    with pytest.raises(SystemExit, match="이유"):
        run.send([request("p")], "정책")
    assert used[used.index("--network") + 1] == run.NETWORK and used[used.index("--pull") + 1] == "never"
    assert used[-1] == hashlib.sha256("정책".encode()).hexdigest()


def test_a_broken_log_line_does_not_hide_the_ones_after_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    req, used = request("p"), []
    lines = [record(request("q"), []), '{"transaction" 깨진 줄', "Caddy의 다른 글", record(req, ["942100"])]

    def started(command: list[str], **given: Any) -> Any:
        used.extend(command)
        return SimpleNamespace(stdout=[])

    monkeypatch.setattr(subprocess, "Popen", started)
    coraza = run.Coraza(tmp_path)
    vars(coraza)["process"] = SimpleNamespace(stdout=[line + "\n" for line in lines])
    coraza._read()  # 스레드를 기다리지 않고 여기서 읽는다.
    logs = coraza.take({"a": "200", "b": "200"})
    assert logs[req.id] == [lines[3]] and len(logs) == 2
    assert used[used.index("--network") + 1] == run.NETWORK and not {"-p", "-P", "--publish"} & set(used)


def test_the_request_is_sent_as_written() -> None:
    req = request("p", "/a%2e%2e/?q=%27<b>", method="POST", body="a=\udcff한글", content_type="text/plain")
    sent = sender.raw({"method": req.method, "uri": req.uri, "body": req.body, "headers": run.headers_of(req)})
    head, _, body = sent.partition(b"\r\n\r\n")
    assert head.startswith(b"POST /a%2e%2e/?q=%27<b> HTTP/1.1\r\n") and body == b"a=\xff" + "한글".encode()
    assert f"Content-Length: {len(body)}".encode() in head and b"Content-Type: text/plain" in head
    assert f"X-DefenseLoop-Test-Id: {req.id}".encode() in head
    broken = request("p", method="POST", body="a", content_type="text/plain\r\nHost: other")
    assert "Content-Type" not in run.headers_of(broken)


@pytest.mark.parametrize("mark", ["folder", "file"])  # worktree에서는 .git이 파일이다.
def test_results_with_attack_values_stay_outside_any_repository(tmp_path: Path, mark: str) -> None:
    if mark == "folder":
        (tmp_path / ".git").mkdir()
    else:
        (tmp_path / ".git").write_text("gitdir: x", encoding="utf-8")
    for out in (tmp_path, tmp_path / "a" / "b", run.HERE / "results"):
        with pytest.raises(SystemExit, match="저장소 밖"):
            run.prepare(tmp_path, out)


# ---- 고르기


@pytest.mark.parametrize(
    ("given", "rules", "blocked_by", "expected"),
    [
        ({}, ["942100"], "", "sqli"),
        ({"kind": "xss"}, ["941100", "942100"], "", "xss"),
        ({"kind": "xss"}, ["942100"], "", None),
        ({}, ["941100", "942100"], "", None),
        ({}, ["942100", "932100"], "", None),
        ({}, ["942100", "911100"], "", None),
        ({}, ["942100", "920350"], "", None),
        ({}, [], "", None),
        ({}, ["942100"], "200002", None),
        ({"label": "benign"}, ["942100", "941100", "930130"], "", "930"),
        ({"uri": "/?q=" + "a" * run.MAX_LOG}, ["942100"], "", None),
        ({"uri": "/x/.env"}, ["930130"], "", None),
        ({"uri": "/x/.npmrc"}, ["930130"], "", "file"),
        ({"label": "benign", "uri": "/x/.env"}, ["930130"], "", None),
        ({"label": "benign", "uri": "/x/.env"}, ["942100"], "", "942"),
        ({"uri": "/?q=http://10.0.0.1/"}, ["934110"], "", "ssrf"),
        ({"uri": "/?q=http%3A//LOCALHOST/"}, ["934110"], "", None),
        ({"uri": "/?q=http://169.254.169.254/x"}, ["934110"], "", None),
        ({"label": "benign", "uri": "/?q=http://localhost/"}, ["934110"], "", None),
        ({"kind": "xxe", "body": "<!ENTITY a SYSTEM 'b'>"}, ["941130"], "", "xxe"),
        ({"kind": "xxe", "uri": "/?q=xmlns"}, ["941130"], "", None),
    ],
)
def test_a_request_is_used_only_when_its_type_is_clear(
    given: dict[str, Any], rules: list[str], blocked_by: str, expected: str | None
) -> None:
    req = request("p", **given)
    found = run.judge(req, [record(req, rules, blocked_by)])
    assert found.kind == expected and bool(found.reason) == (expected is None)


def test_a_request_without_exactly_one_log_is_left_out() -> None:
    req = request("p")
    line = record(req, ["942100"])
    assert run.judge(req, []) == run.judge(req, [line, line]) == run.Judgement(None, "로그가 하나가 아님")


def test_the_matched_value_is_read_without_the_words_around_it() -> None:
    texts = [
        "Matched Data: a: b found within ARGS:x: y: value: 1",
        "Matched Data: part found within ARGS:data:",
        "alone",
    ]
    log = {"matchedData": [{"text": text} for text in [*texts, texts[0]]]}
    assert run.matched_values(log) == ("y: value: 1", "part", "alone")


def test_every_attack_type_belongs_to_one_group() -> None:
    kinds = [kind for _, group in run.BUCKETS.values() for kind in group]
    assert len(kinds) == len(set(kinds)) and set(sources.FAMILIES) <= set(kinds)
    assert not any(sources.family(rule) for rule in ("932100", "913100", "911100"))


def test_values_are_read_from_the_query_the_form_and_json() -> None:
    form = {"method": "POST", "content_type": "application/x-www-form-urlencoded"}
    assert run.values_of(request("p", "/?a=1%202&b=", body="c=3", **form)) == ["1 2", "3"]
    assert run.values_of(request("p", body='{"a":["x",{"b":"y=z"}]}', content_type="application/json")) == ["x", "y=z"]
    assert run.values_of(request("p", "/only/path")) == ["/only/path"]
    assert run.values_of(request("p", "/?whole", method="POST", body="<a b='c=d'/>", content_type="text/xml")) == [
        "whole",
        "<a b='c=d'/>",
    ]
    deep = "[" * 100_000
    assert run.values_of(request("p", body=deep, content_type="application/json")) == [deep]


WORDS = ("apple river", "stone cloud", "green hammer", "quiet window", "paper engine", "yellow planet")


def judged(place: str, value: str, kind: str, **given: Any) -> tuple[Any, Any]:
    return request(place, f"/?q={value}", **given), run.Judgement(kind, "", (), (value,))


def test_one_site_or_ip_and_one_value_do_not_fill_the_set() -> None:
    normal = [
        judged(f"n{n}", word, "942" if n % 2 else "941", source="wcp", label="benign") for n, word in enumerate(WORDS)
    ]
    attacks = [judged(f"a{n}", word, "sqli", source="zenodo", origin="ip") for n, word in enumerate(WORDS)]
    same = [judged(f"s{n}", f"select {n} from users", "xss") for n in range(5)]
    taught = [judged("t", "drop the old table", "php")]
    kept, left = run.choose([*normal, *attacks, *same, *taught], [run.shingles("DROP  the old table")])
    assert sorted(row["kind"][:2] for row in kept) == ["94"] * 3 + ["sq"] * 3 + ["xs"]
    assert Counter((row["source"], row["reason"]) for row in left) == {
        ("wcp", "한 IP나 한 사이트에서 정한 수를 넘음"): 3,
        ("zenodo", "한 IP나 한 사이트에서 정한 수를 넘음"): 3,
        ("crs-tests", "다른 후보와 비슷함"): 4,
        ("crs-tests", "학습이나 검증의 값과 비슷함"): 1,
    }


def test_one_ip_is_counted_for_each_type_and_other_sources_have_no_limit() -> None:
    logs = [
        judged(f"{kind}{word}", word, kind, source="zenodo", origin="ip")
        for word in WORDS[:3]
        for kind in ("sqli", "xss")
    ]
    kept, left = run.choose([*logs, *(judged(word, word, "php") for word in WORDS)], [])
    assert Counter(row["kind"] for row in kept) == {"sqli": 3, "xss": 3, "php": 6} and not left


def test_both_the_matched_value_and_the_request_are_compared_with_learned_values() -> None:
    taught = [run.shingles("drop the old table")]
    matched = (request("m", "/?q=other"), run.Judgement("sqli", "", (), ("drop the old table",)))
    sent = (request("s", "/?q=drop the old table"), run.Judgement("sqli", "", (), ("other",)))
    assert run.choose([matched, sent], taught)[0] == []


def test_requests_that_match_with_the_same_value_are_the_same() -> None:
    pair = [
        (request(f"p{n}", f"/{word}?a={word}&b={n}"), run.Judgement("sqli", "", (), ("select 1 from t",)))
        for n, word in enumerate(WORDS)
    ]
    kept, left = run.choose(pair, [])
    assert len(kept) == 1 and {row["reason"] for row in left} == {"다른 후보와 비슷함"}


def test_one_source_stops_when_it_has_enough(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run, "PER_QUEUE", 2)
    rows = [judged(f"{source}{word}", word, "sqli", source=source) for word in WORDS for source in ("a", "b")]
    monkeypatch.setattr(run, "alike", lambda mine, others: False)
    kept, left = run.choose(rows, [])
    assert Counter(row["request"].source for row in kept) == {"a": 2, "b": 2}
    assert {row["reason"] for row in left} == {"후보가 이미 넉넉함"}


def test_types_and_sources_take_turns_in_the_reading_order() -> None:
    kept = [
        {"request": request(f"{kind}{source}{n}", source=source), "kind": kind, "turn": 0}
        for kind, source, count in (("rfi", "a", 9), ("ssrf", "a", 2), ("ssrf", "b", 9), ("sqli", "a", 1))
        for n in range(count)
    ]
    ordered = run.in_reading_order(kept)
    assert [row["bucket"] for row in ordered] == ["sqli"] + ["remote"] * 20
    front = [(row["kind"], row["request"].source) for row in ordered[1:7]]
    assert front == [("rfi", "a"), ("ssrf", "a"), ("ssrf", "b")] * 2
    assert [row["order"] for row in ordered] == [1, *range(1, 21)]


def test_only_train_and_validation_values_are_compared(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("eval-v1", "train-v1", "types-v1"):
        rows = [{"split": split, "value": f"{name} {split}"} for split in ("train", "validation", "test", "holdout")]
        (tmp_path / name).mkdir()
        (tmp_path / name / "requests.jsonl").write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    monkeypatch.setattr(run, "REQUESTS", tmp_path)
    learned = run.learned_values()
    assert len(learned) == 6 and run.shingles("eval-v1 train") in learned
    assert not any(run.shingles(f"eval-v1 {split}") in learned for split in ("test", "holdout"))


# ---- 전체


class World:
    """Docker 대신 답한다. 차단에서는 정책 파일에 적힌 규칙만 막는다."""

    def __init__(self, rules: dict[str, list[str]], lost: tuple[int, int] = (0, 0)) -> None:
        self.rules, self.lost = rules, lost  # 관측과 차단에서 잃는 로그의 수
        self.sent: list[tuple[list[Any], str]] = []
        self.commands: list[tuple[str, ...]] = []

    def docker(self, *args: str, check: bool = True) -> str:
        self.commands.append(args)
        return ""

    def send(self, requests: list[Any], policy: str) -> dict[str, str]:
        self.sent.append((requests, policy))
        return {req.id: "200" for req in requests}

    def coraza(self, folder: Path) -> Any:
        return SimpleNamespace(image="image", take=lambda statuses: self.take(folder))

    def take(self, folder: Path) -> dict[str, list[str]]:
        requests, policy = self.sent[-1]
        file = folder / "defenseloop.conf"
        on = file.read_text(encoding="utf-8") if file.exists() else ""
        assert on == policy
        logs = {}
        for req in requests[self.lost[len(self.sent) - 1] :]:
            rules = self.rules.get(req.uri, [])
            stop = next((rule for rule in rules if f'ById {rule} "deny' in on), "")
            logs[req.id] = [record(req, [] if stop else rules, stop)]
        return logs


@pytest.fixture
def small(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """자료 여섯 가지가 있는 폴더와 비어 있는 결과 폴더의 명령"""
    folder = tmp_path / "given"
    paths = ("gotestwaf/testcases/a", "nuclei/http/a", "crs-tests/tests/a", "httpparams/payload_full.csv")
    for name in (*paths, "zenodo-modsec/owasp.zip", "wcp-legitimate/legitimate.zip", "SOURCES.txt"):
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text("x", encoding="utf-8")
    found: dict[str, Any] = {
        name: ([], Counter()) for name in ("zenodo", "httpparams", "gotestwaf", "nuclei", "crs-tests")
    }
    uris = ("/?q=union select", "/?q=nothing", "/?q=not blocked")
    found["crs-tests"] = ([request(uri, uri) for uri in uris], Counter({"뺌": 2}))
    normal = [request("n", "/?q=select a gift", source="wcp", label="benign", origin="site")]
    monkeypatch.setattr(sources, "collect", lambda folder, per_site: {**found, "wcp": (normal, Counter())})
    real = subprocess.run

    def without_docker(command: list[str], *args: Any, **kwargs: Any) -> Any:
        # Linux의 platform.platform()도 subprocess로 uname을 부른다.
        return SimpleNamespace(returncode=0) if command[0] == "docker" else real(command, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", without_docker)
    monkeypatch.setattr(run, "learned_values", list)
    monkeypatch.setattr(run.base, "content_rules", lambda: ["942100"])
    return ["run.py", str(folder), str(tmp_path / "out")]


RULES = {"/?q=union select": ["942100", "942999"], "/?q=not blocked": ["942999"], "/?q=select a gift": ["942100"]}


def test_only_requests_a_content_rule_blocks_become_candidates(
    small: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    world, out = World(RULES), Path(small[2])
    monkeypatch.setattr(run, "docker", world.docker)
    monkeypatch.setattr(run, "send", world.send)
    monkeypatch.setattr(run, "Coraza", world.coraza)
    monkeypatch.setattr(sys, "argv", small)
    run.main()

    assert ("network", "create", "--internal", run.NETWORK) in world.commands
    assert ("rm", "-f", run.SENDER, run.CORAZA) in world.commands and ("network", "rm", run.NETWORK) in world.commands
    assert [len(requests) for requests, _ in world.sent] == [4, 3]
    rows = [json.loads(line) for line in (out / "candidates.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(row["bucket"], row["kind"], row["rules"]) for row in rows] == [
        ("sqli", "sqli", ["942100", "942999"]),
        ("benign", "942", ["942100"]),
    ]
    assert not any("select" in str(value) for row in rows for key, value in row.items() if key != "place")
    counts = json.loads((out / "counts.json").read_text(encoding="utf-8"))
    assert counts["sources"]["crs-tests"] == {
        "droppedBeforeSending": {"뺌": 2},
        "sent": 3,
        "droppedAfterSending": {"규칙에 걸리지 않음": 1, "차단에서 내용 규칙이 막지 않음": 1},
        "candidates": 1,
    }
    with gzip.open(out / "left-out.jsonl.gz", "rt", encoding="utf-8") as file:
        assert len(file.readlines()) == 2


@pytest.mark.parametrize(("lost", "said"), [((1, 0), "4건 가운데 1건"), ((0, 1), "3건 가운데 1건")])
def test_a_run_that_lost_its_logs_leaves_no_result(
    lost: tuple[int, int], said: str, small: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    world = World(RULES, lost)
    monkeypatch.setattr(run, "docker", world.docker)
    monkeypatch.setattr(run, "send", world.send)
    monkeypatch.setattr(run, "Coraza", world.coraza)
    monkeypatch.setattr(sys, "argv", small)
    with pytest.raises(SystemExit, match=said):
        run.main()
    assert not Path(small[2]).exists() and ("network", "rm", run.NETWORK) in world.commands


def test_a_run_does_not_start_beside_another(small: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run, "docker", lambda *args, check=True: f"other\n{run.NETWORK}\n")
    monkeypatch.setattr(sys, "argv", small)
    with pytest.raises(SystemExit, match="다른 실행"):
        run.main()
