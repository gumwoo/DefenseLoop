"""공격이 실습 앱에서 효과를 냈는지 앱의 응답으로 정한다(라벨 기준서 4-1절의 응답 신호).

기준은 앱에 직접 보내기 전에 정했다. 결과를 보고 고치지 않는다.
"""

import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote

CONFIRMED, NONE, UNKNOWN = "confirmed", "none", "unknown"

FILE_POINTS = {
    "GET /ftp/{file} file": "/ftp/",
    "GET /encryptionkeys/{file} file": "/encryptionkeys/",
    "GET /support/logs/{file} file": "/support/logs/",
    "GET /assets/i18n/{file} file": "/assets/i18n/",
}
FIRST_PAGE = "/"
OPENING_TAG = re.compile(r"""<[A-Za-z](?:"[^"]*"|'[^']*'|[^'">])*>""")
PLAIN_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PASSWD = "root:x:0:0"
COMMAND_OUTPUT = re.compile(r"uid=\d+\(|root:x:0:0|Linux \S+ \d+\.\d+|PRETTY_NAME=|PATH=")


def control_uri(point: str, value: object) -> str | None:
    """경로 조작 없이 같은 이름의 파일을 달라는 요청. 파일을 주는 지점이 아니면 없다."""
    if point not in FILE_POINTS or not isinstance(value, str):
        return None
    path = unquote(unquote(value)).split("\0")[0]
    return FILE_POINTS[point] + quote(re.split(r"[/\\]", path)[-1])


def _json(response: Mapping[str, Any]) -> Any:
    try:
        return json.loads(response["body"])
    except ValueError:
        return None


def _rows(response: Mapping[str, Any]) -> list[dict[str, Any]]:
    parsed = _json(response)
    data = parsed.get("data") if isinstance(parsed, dict) else None
    return [row for row in data if isinstance(row, dict)] if isinstance(data, list) else []


def _has_token(response: Mapping[str, Any]) -> bool:
    parsed = _json(response)
    if not isinstance(parsed, dict):
        return False
    found = [(parsed.get("authentication"), "token"), (parsed.get("data"), "tmpToken")]
    return any(isinstance(part, dict) and part.get(name) for part, name in found)


def _unasked_data(point: str, value: object, response: Mapping[str, Any]) -> bool:
    """값으로 찾는 지점이 보낸 값과 맞지 않는 데이터를 돌려줬는지."""
    sent = value if isinstance(value, str) else json.dumps(value)
    rows = _rows(response)
    if point == "GET /rest/products/search q":
        return any(sent.lower() not in f"{row.get('name')}\n{row.get('description')}".lower() for row in rows)
    if point == "GET /api/Challenges/ name":
        return any(row.get("name") != sent for row in rows)
    if point == "GET /rest/track-order/{id} id":  # 앱은 긴 값을 자르고 끝에 ...을 붙인다.
        return any(not sent.startswith(str(row.get("orderId")).removesuffix("...")) for row in rows)
    if point == "GET /rest/products/{id}/reviews id":
        asked = re.match(r"\d*", sent)
        return any(str(row.get("product")) != (asked[0] if asked else "") for row in rows)
    if point == "GET /rest/user/security-question email":
        parsed = _json(response)
        return isinstance(parsed, dict) and bool(parsed.get("question")) and not PLAIN_EMAIL.fullmatch(sent)
    return False


def _runs_in_page(point: str, value: object, response: Mapping[str, Any]) -> bool:
    """보낸 태그가 브라우저가 HTML로 읽는 자리에 그대로 있는지."""
    sent = value if isinstance(value, str) else json.dumps(value)
    tags = OPENING_TAG.findall(sent)
    places = []
    if (response["contentType"] or "").startswith("text/html"):
        places.append(response["body"])
    if point == "GET /rest/track-order/{id} id":
        places += [str(row.get("orderId")) for row in _rows(response)]
    if point == "GET /rest/saveLoginIp True-Client-IP":
        parsed = _json(response)
        places += [str(parsed.get("lastLoginIp"))] if isinstance(parsed, dict) else []
    if not tags:
        return bool({'"', "'"} & set(sent)) and any(sent in place for place in places)
    return any(tag in place for tag in tags for place in places)


def _got_file(
    point: str, response: Mapping[str, Any], controls: Mapping[str, Mapping[str, Any]], uri: str | None
) -> bool:
    if uri is None:
        return PASSWD in response["body"]
    same = {controls[FIRST_PAGE]["bodySha256"], controls[uri]["bodySha256"]}
    return response["status"] // 100 == 2 and response["bodySha256"] not in same


def app_impact(
    request: Mapping[str, Any],
    response: Mapping[str, Any],
    controls: Mapping[str, Mapping[str, Any]],
) -> str | None:
    """None이면 응답으로 정할 수 없어 사람이 정한다.

    request는 요청 세트의 category, point, value와 정상 값에 앱이 주는 normalStatus다.
    response는 앱의 status, contentType, body, bodySha256이다. controls는 견줄 요청의 응답이다(control_uri, 첫 화면).
    """
    category, point, value = request["category"], request["point"], request["value"]
    if category in ("jndi", "scanner"):
        return None
    if response["status"] is None or response["status"] == 429:
        return UNKNOWN
    let_in = request["normalStatus"] >= 400 and response["status"] // 100 == 2
    if category in ("sqli", "nosqli"):
        found = let_in or _has_token(response) or _unasked_data(point, value, response)
    elif category == "xss":
        found = _runs_in_page(point, value, response)
    elif category == "traversal":
        uri = control_uri(point, value)
        found = _got_file(point, response, controls, uri) or (uri is None and let_in)
    elif category == "cmdi":
        sent = value if isinstance(value, str) else json.dumps(value)
        output = COMMAND_OUTPUT.search(response["body"])
        return CONFIRMED if output and output[0] not in sent else None
    else:
        raise ValueError(f"응답 신호를 정하지 않은 범주다: {category}")
    return CONFIRMED if found else NONE
