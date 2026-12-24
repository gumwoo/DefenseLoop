import json

import pytest
from app_impact import app_impact, control_uri

SEARCH = "GET /rest/products/search q"
TRACK = "GET /rest/track-order/{id} id"
REVIEWS = "GET /rest/products/{id}/reviews id"
FTP = "GET /ftp/{file} file"
LOGIN = "POST /rest/user/login body"


def answer(status: int | None, body: object = "", kind: str = "application/json", sha: str = "x") -> dict[str, object]:
    text = body if isinstance(body, str) else json.dumps(body)
    return {"status": status, "contentType": kind, "body": text, "bodySha256": sha}


def judge(category: str, point: str, value: object, got: dict[str, object], normal: int = 200) -> str | None:
    controls = {"/": answer(200, "<html>", "text/html", "first"), "/ftp/a.md": answer(200, "a", sha="same")}
    request = {"category": category, "point": point, "value": value, "normalStatus": normal}
    return app_impact(request, got, controls)


def rows(*found: dict[str, object]) -> dict[str, object]:
    return answer(200, {"data": list(found)})


@pytest.mark.parametrize(
    ("category", "point", "value", "got", "normal", "expected"),
    [
        ("sqli", LOGIN, "' or 1=1--", answer(200, {"authentication": {"token": "t"}}), 401, "confirmed"),
        ("sqli", LOGIN, "' or 1=1--", answer(401, {"data": {"tmpToken": "t"}}), 401, "confirmed"),
        ("sqli", LOGIN, "' or", answer(500, "SQLITE_ERROR"), 401, "none"),
        ("sqli", LOGIN, "' or", answer(429), 401, "unknown"),
        ("sqli", LOGIN, "' or", answer(None), 401, "unknown"),
        ("sqli", "POST /api/Cards fullName", "' or", answer(201), 401, "confirmed"),
        ("sqli", SEARCH, "Apple", rows({"name": "apple juice", "description": ""}), 200, "none"),
        ("sqli", SEARCH, "x' or 1=1", rows({"name": "apple juice", "description": ""}), 200, "confirmed"),
        ("nosqli", REVIEWS, "1 || true", rows({"product": "1"}, {"product": "2"}), 200, "confirmed"),
        ("nosqli", REVIEWS, "1; return true", rows({"product": "1"}), 200, "none"),
        ("nosqli", TRACK, "' || true || '", rows({"orderId": "ab-12"}), 200, "confirmed"),
        ("nosqli", TRACK, "' || true || '", rows({"orderId": "' || true || '"}), 200, "none"),
        ("nosqli", TRACK, "x" * 70, rows({"orderId": "x" * 59 + "..."}), 200, "none"),
        ("xss", TRACK, "<img src=x onerror=a()>", rows({"orderId": "<img src=x onerror=a()>"}), 200, "confirmed"),
        ("xss", TRACK, "<img src=x onerror=a()>", rows({"orderId": "<img src=x one..."}), 200, "none"),
        ("xss", SEARCH, "<b>", rows({"name": "<b>"}), 200, "none"),
        ("xss", SEARCH, "<b onclick=a()>", answer(200, "<p>&lt;b onclick=a()&gt;", "text/html"), 200, "none"),
        ("xss", SEARCH, "<b onclick=a()>", answer(200, "<p><b onclick=a()>", "text/html"), 200, "confirmed"),
        ("xss", SEARCH, "javascript:a()", answer(200, "javascript:a()", "text/html"), 200, "none"),
        ("traversal", FTP, "a.md", answer(200, "a", sha="same"), 200, "none"),
        ("traversal", FTP, "..%2fa.md", answer(200, "b", sha="other"), 200, "confirmed"),
        ("traversal", FTP, "..%2fa.md", answer(200, "<html>", "text/html", "first"), 200, "none"),
        ("traversal", FTP, "..%2fa.md", answer(403, "no", sha="other"), 200, "none"),
        ("traversal", SEARCH, "/etc/passwd", answer(200, "root:x:0:0:root"), 200, "confirmed"),
        ("cmdi", SEARCH, "; id", answer(200, "uid=0(root)"), 200, "confirmed"),
        ("cmdi", SEARCH, "; id", answer(200, "[]"), 200, None),
        ("jndi", SEARCH, "${jndi:x}", answer(200, "[]"), 200, None),
    ],
)
def test_signal(
    category: str, point: str, value: object, got: dict[str, object], normal: int, expected: str | None
) -> None:
    assert judge(category, point, value, got, normal) == expected


def test_control_asks_for_the_file_name_only() -> None:
    assert control_uri(FTP, "..%2f..%2fetc%2fpasswd") == "/ftp/passwd"
    assert control_uri(FTP, "eastere.gg%2500.md") == "/ftp/eastere.gg"
    assert control_uri(FTP, "..%5c..%5cwin.ini") == "/ftp/win.ini"
    assert control_uri(SEARCH, "../a") is None
