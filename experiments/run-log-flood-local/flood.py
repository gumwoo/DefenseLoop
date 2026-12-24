"""로그 폭주 시험에 쓸 합성 AWS WAF 로그.

로그를 쌓아 두지 않는다. 몇 번째 로그인지만 알면 그 로그와 저장된 시각을 그때 만든다. 그래서 서버는 물어본
구간만 만들고, 측정 도구는 같은 설정으로 정답 목록을 다시 만든다. 설정(시드와 시작 시각 포함)이 같으면 바이트까지 같다.
"""

import json
from dataclasses import dataclass
from hashlib import blake2b, sha256
from typing import Any

ACCOUNT = "111122223333"  # AWS 문서의 예시 계정
WEB_ACL = f"arn:aws:wafv2:ap-northeast-2:{ACCOUNT}:regional/webacl/flood/00000000-0000-0000-0000-000000000000"
SQLI_GROUP = "AWSManagedRulesSQLiRuleSet"
GROUPS = (
    "AWSManagedRulesCommonRuleSet",
    SQLI_GROUP,
    "AWSManagedRulesKnownBadInputsRuleSet",
    "AWSManagedRulesUnixRuleSet",
)
SPREAD = 250  # 로그 크기는 평균에서 이만큼까지 고르게 흩어진다.
SMALLEST_MEAN = (
    2_100  # 이보다 작으면 채울 자리가 없는 로그가 생겨 평균이 맞지 않는다(가장 긴 로그의 나머지 부분이 1,847바이트).
)
MOST = 1 << 24  # IP(10.0.0.0/8)로 번호를 적을 수 있는 수


@dataclass(frozen=True)
class Flood:
    """로그가 언제 얼마나 생기고 언제 저장되는지. 로그는 0번부터 `count - 1`번까지다."""

    seed: int
    start_ms: int
    per_second: int = 200
    seconds: int = 600
    record_bytes: int = 2_119  # 로그 한 건의 평균 크기
    # 로그가 생기고 저장될 때까지. 미니 스택에서 잰 중앙값(약 12초)과 최대(약 20초)에 맞췄다.
    # 그 사이에 고르게 흩어지는 것은 지어낸 모양이다.
    min_delay_ms: int = 4_000
    max_delay_ms: int = 20_000
    late_share: float = 0.0  # 이 비율의 로그는 max_delay_ms보다 늦게, late_ms까지 늦는다.
    late_ms: int = 600_000

    def __post_init__(self) -> None:
        if not (self.start_ms > 0 and self.per_second > 0 and self.seconds > 0 and self.count <= MOST):
            raise ValueError("시작 시각, 초당 건수, 시간은 0보다 커야 하고 로그는 2^24건까지다.")
        if self.record_bytes < SMALLEST_MEAN:
            raise ValueError(f"로그 평균 크기는 {SMALLEST_MEAN}바이트부터다.")
        if not 0 <= self.min_delay_ms <= self.max_delay_ms < self.late_ms or not 0 <= self.late_share <= 1:
            raise ValueError("지연은 0 <= 최소 <= 최대 < 늦은 로그의 최대, 늦은 로그의 비율은 0~1이어야 한다.")

    @property
    def count(self) -> int:
        return self.per_second * self.seconds

    @property
    def end_ms(self) -> int:
        """새 로그가 더 생기지 않는 시각."""
        return self.start_ms + self.seconds * 1000

    def timestamp(self, number: int) -> int:
        return self.start_ms + number * 1000 // self.per_second

    def first_from(self, ms: int) -> int:
        """이 시각이나 그 뒤에 생긴 첫 로그의 번호. 없으면 `count`."""
        return min(max(-(-(ms - self.start_ms) * self.per_second // 1000), 0), self.count)

    def stored_at(self, number: int) -> int:
        """CloudWatch Logs에 저장된 시각. 이때부터 조회에 보인다."""
        draw = self._draw(number)
        delay = self.min_delay_ms + _int(draw[0:4]) % (self.max_delay_ms - self.min_delay_ms + 1)
        if _int(draw[4:8]) < self.late_share * 2**32:
            delay = self.max_delay_ms + 1 + _int(draw[8:12]) % (self.late_ms - self.max_delay_ms)
        return self.timestamp(number) + delay

    def client_ip(self, number: int) -> str:
        """로그마다 다르다. 앱이 저장하는 값으로 몇 번째 로그인지 알아본다. 앱은 이 값을 사건을 묶는 데 쓰지 않는다."""
        return f"10.{number >> 16}.{number >> 8 & 255}.{number & 255}"

    def number_of(self, client_ip: str | None, timestamp_ms: int) -> int | None:
        """이 IP와 시각을 가진 로그의 번호. 이 폭주의 로그가 아니면 None."""
        parts = (client_ip or "").split(".")
        if len(parts) != 4 or parts[0] != "10" or not all(part.isdecimal() for part in parts):
            return None
        number = int(parts[1]) << 16 | int(parts[2]) << 8 | int(parts[3])
        return number if number < self.count and self.timestamp(number) == timestamp_ms else None

    def message(self, number: int) -> str:
        """AWS WAF 로그 한 건. 절반은 규칙에 걸리지 않고, 나머지는 SQL 주입 규칙에 걸려 통과하거나 막힌다."""
        draw = self._draw(number)
        kind, trace = draw[12], draw[16:24].hex()
        if kind < 128:
            request = _request("GET", f"/api/Products/{number % 1000}", "")
            text = _record(request, None, blocked=False)
        elif kind < 205:
            request = _request("POST", "/rest/user/login", "")
            text = _record(request, "SQLi_BODY", blocked=False)
        else:
            request = _request("GET", "/rest/products/search", f"q=pear{number}%27%20OR%201%3D1--")
            text = _record(request, "SQLi_QUERYARGUMENTS", blocked=True)
        timestamp = self.timestamp(number)
        text = (
            text.replace("@timestamp@", str(timestamp), 1)
            .replace("@ip@", self.client_ip(number), 1)
            # 마지막 8자리가 번호라 겹치지 않는다. 모양은 ALB가 붙이는 추적 ID와 같다.
            .replace("@id@", f"1-{timestamp // 1000:08x}-{trace}{number:08x}", 1)
        )
        size = self.record_bytes - SPREAD + _int(draw[13:15]) % (2 * SPREAD + 1)
        missing = size - len(text.encode()) + len("@fill@")
        return text.replace("@fill@", (draw.hex() * (missing // 64 + 1))[: max(missing, 0)], 1)

    def key(self, number: int) -> str:
        """앱이 `waf_event.source_event_id`에 넣는 값(기록 줄의 SHA-256)."""
        return sha256(self.message(number).encode()).hexdigest()

    def _draw(self, number: int) -> bytes:
        return blake2b(f"{self.seed}:{number}".encode(), digest_size=32).digest()


def _int(data: bytes) -> int:
    return int.from_bytes(data)


def _request(method: str, path: str, args: str) -> dict[str, Any]:
    headers = {
        "Host": "shop.example",
        "User-Agent": "flood-test/1.0",
        "Accept": "*/*",
        "Cookie": "session=@fill@",
    }
    return {
        "clientIp": "@ip@",
        "country": "-",
        "headers": [{"name": name, "value": value} for name, value in headers.items()],
        "uri": path,
        "args": args,
        "httpVersion": "HTTP/1.1",
        "httpMethod": method,
        "requestId": "@id@",
        "fragment": "",
        "scheme": "http",
        "host": "shop.example",
    }


def _record(request: dict[str, Any], rule: str | None, *, blocked: bool) -> str:
    """미니 스택에서 받은 로그의 필드. 본문 크기에 관한 셋(README.md)은 앱이 읽지 않아 뺐다.

    막은 그룹 뒤의 그룹은 검사하지 않아 남지 않고, 막은 규칙에 걸린 값은 최상위에만 남는다.
    """
    matched = {
        "conditionType": "SQL_INJECTION",
        "location": "BODY" if rule == "SQLi_BODY" else "ALL_QUERY_ARGS",
        "matchedData": ['{"email":"배', "OR", "1", "=", "1"] if rule == "SQLi_BODY" else ["pear", "OR", "1", "=", "1"],
        "matchedFieldName": "",
        "sensitivityLevel": "LOW",
    }
    groups = []
    for name in GROUPS[: GROUPS.index(SQLI_GROUP) + 1] if blocked else GROUPS:
        hit = rule if name == SQLI_GROUP else None
        ended = {"ruleId": hit, "action": "BLOCK", "overriddenAction": "BLOCK", "ruleMatchDetails": None}
        counted = {"ruleId": hit, "action": "COUNT", "overriddenAction": "BLOCK", "ruleMatchDetails": [matched]}
        groups.append(
            {
                "ruleGroupId": f"AWS#{name}#Version_1.0",
                "terminatingRule": ended if hit and blocked else None,
                "nonTerminatingMatchingRules": [counted] if hit and not blocked else [],
                "excludedRules": None,
                "customerConfig": None,
            }
        )
    record = {
        "timestamp": "@timestamp@",
        "formatVersion": 1,
        "webaclId": WEB_ACL,
        "terminatingRuleId": SQLI_GROUP if blocked else "Default_Action",
        "terminatingRuleType": "MANAGED_RULE_GROUP" if blocked else "REGULAR",
        "action": "BLOCK" if blocked else "ALLOW",
        "terminatingRuleMatchDetails": [matched] if blocked else [],
        "httpSourceName": "ALB",
        "httpSourceId": f"{ACCOUNT}-app/flood/0000000000000000",
        "ruleGroupList": groups,
        "rateBasedRuleList": [],
        "nonTerminatingMatchingRules": [],
        "requestHeadersInserted": None,
        "responseCodeSent": None,
        "httpRequest": request,
        "labels": [{"name": f"awswaf:managed:aws:sql-database:{rule}"}] if rule else [],
    }
    text = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    return text.replace('"@timestamp@"', "@timestamp@", 1)
