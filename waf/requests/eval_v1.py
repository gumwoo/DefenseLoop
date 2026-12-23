"""평가용 요청 세트 v1 생성기. 고정 테스트·검증·hold-out·학습에 쓸 요청을 나눠 만들고,
그룹이 섞이지 않는지, 겉모양만으로 정답이 드러나지 않는지 검사한다.

재검증에 쓰는 v0(generate.py, generated/)과 따로 둔다. control-plane은 v1을 읽지 않는다.
무작위를 쓰지 않는다. 같은 값 목록(eval_v1_values.py)과 같은 배치면 바이트 단위로 같은 결과가 나온다.
요청을 보내지 않는다. 어느 요청이 어느 사건 유형이 되는지는 실행해야 알 수 있어, 여기서는 후보만 센다.

저장소 루트에서 실행:
  uv run --project services/agent python waf/requests/eval_v1.py            # 만들고 센다
  uv run --project services/agent python waf/requests/eval_v1.py --holdout  # hold-out 후보 계열을 견준다
"""

import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urlsplit

import eval_v1_values as values
import generate as v0

OUT = Path(__file__).resolve().parent / "eval-v1"
SPLITS = {"test": "고정 테스트", "validation": "검증", "holdout": "hold-out", "train": "학습"}

# hold-out 계열(eval/dataset-size.md 4절). 여기 든 요청은 hold-out에만 두고, hold-out에는 여기 든 것만 둔다.
HOLDOUT_CATEGORIES = {"cmdi"}
HOLDOUT_AREAS = {"배송지·결제수단"}

PER_UNIT = 5  # 위험 요청 단위(범주, 지점) 하나에 넣는 요청 수. 고정 테스트의 그룹당 상한과 같다.
# 겉모양 하나의 비율이 두 라벨 사이에서 이 배수나 이 차이를 넘게 다르면 세트를 쓰지 않는다(이 생성기의 결정).
MAX_SKEW = 3
MAX_GAP = 0.35
GROUP_CAP = 5  # 고정 테스트에서 그룹 하나가 유형마다 넣을 수 있는 사건 수(eval/dataset-size.md 4절)
MIN_TEST_GROUPS = 8
# 유형마다 필요한 사건 수. 검증은 13~14건이라 큰 쪽으로 둔다.
NEED = {"test": 40, "validation": 14}
HOLDOUT_NEED = 30  # hold-out은 계열마다 유형을 합쳐 센다.

# 로컬 CRS가 허용하는 메서드. 나머지는 정상 요청도 메서드 규칙(911100)에 걸린다(v0 기록에서 PUT·PATCH로 확인).
CRS_ALLOWED_METHODS = {"GET", "HEAD", "POST", "OPTIONS"}

VALUE = "\0"  # 값이 들어가는 자리
FAKE_ID = "Zk3xQm8RtY2wLp7Vb"  # 리뷰·패스키 ID 모양의 지어낸 값


@dataclass(frozen=True)
class Slot:
    point: str  # v0과 같은 표기. 헤더에 넣는 것은 헤더 이름만 적는다.
    area: str
    status: int  # 정상 값을 넣었을 때 WAF 없이 앱이 돌려줄 코드. 앱 소스를 읽고 정한 값이고 보내서 확인하지 않았다.
    uri: str
    body: dict[str, object] | None = None
    form: bool = False
    header: str = ""
    header_value: str = VALUE
    nested: bool = False  # 값이 본문 문자열 안의 JSON에 들어간다

    @property
    def method(self) -> str:
        first = self.point.split()[0]
        return first if first.isupper() else "GET"

    @property
    def in_path(self) -> bool:
        return VALUE in self.uri.split("?")[0]


def _password_query() -> str:
    return f"/rest/user/change-password?current={VALUE}&new=Quiet.Lake.4&repeat=Quiet.Lake.4"


ACCOUNT, REVIEW, OPINION, ORDER = "계정", "상품·리뷰", "의견·문의", "장바구니·주문"
PAYMENT, FILES, LEARN, HEADER = "배송지·결제수단", "파일", "챌린지", "공통 헤더"
REGISTER: dict[str, object] = {
    # 이미 있는 계정으로 가입하는 요청. 앱 데이터가 늘지 않고 몇 번을 보내도 답이 같다.
    # 앱은 이메일 형식을 보지 않아서, 이메일 자리에 다른 값을 넣으면 계정이 생긴다. 그래서 그 자리는 쓰지 않는다.
    "email": "jim@juice-sh.op",
    "password": "Quiet.Lake.4",
    "passwordRepeat": "Quiet.Lake.4",
    "securityQuestion": {"id": 2, "question": "Mother's maiden name?"},
    "securityAnswer": "Park",
}
RESET: dict[str, object] = {
    "email": "kim.minsu@example.com",
    "answer": "Park",
    "new": "Quiet.Lake.4",
    "repeat": "Quiet.Lake.4",
}
ADDRESS: dict[str, object] = {
    "country": "대한민국",
    "fullName": "김민수",
    "mobileNum": 1012345678,
    "zipCode": "03925",
    "streetAddress": "월드컵북로 1",
    "city": "서울",
    "state": "",
}
CARD: dict[str, object] = {"fullName": VALUE, "cardNum": 4111111111111111, "expMonth": 5, "expYear": 2090}
ERASE: dict[str, object] = {"email": "kim.minsu@example.com", "securityAnswer": "Park"}
TWO_FACTOR: dict[str, object] = {"password": VALUE, "setupToken": "x", "initialToken": "123456"}

SLOTS = {
    "search": Slot("GET /rest/products/search q", REVIEW, 200, f"/rest/products/search?q={VALUE}"),
    "review": Slot(
        "PUT /rest/products/{id}/reviews message",
        REVIEW,
        201,
        "/rest/products/6/reviews",
        {"message": VALUE, "author": "anonymous"},
    ),
    "review-edit": Slot(
        "PATCH /rest/products/reviews message", REVIEW, 401, "/rest/products/reviews", {"id": FAKE_ID, "message": VALUE}
    ),
    "review-like": Slot("POST /rest/products/reviews id", REVIEW, 401, "/rest/products/reviews", {"id": VALUE}),
    "review-list": Slot("GET /rest/products/{id}/reviews id", REVIEW, 200, f"/rest/products/{VALUE}/reviews"),
    # v0은 로그인 본문의 이메일과 비밀번호를 한 지점으로 적었다. 같은 단위가 되도록 이름을 맞춘다.
    "login": Slot(
        "POST /rest/user/login body", ACCOUNT, 401, "/rest/user/login", {"email": VALUE, "password": "Quiet.Lake.4"}
    ),
    "login-password": Slot(
        "POST /rest/user/login body",
        ACCOUNT,
        401,
        "/rest/user/login",
        {"email": "kim.minsu@example.com", "password": VALUE},
    ),
    "security-question": Slot(
        "GET /rest/user/security-question email", ACCOUNT, 200, f"/rest/user/security-question?email={VALUE}"
    ),
    "change-password": Slot("GET /rest/user/change-password current", ACCOUNT, 500, _password_query()),
    "register-answer": Slot(
        "POST /api/Users securityAnswer", ACCOUNT, 400, "/api/Users", {**REGISTER, "securityAnswer": VALUE}
    ),
    "security-answer": Slot(
        "POST /api/SecurityAnswers answer",
        ACCOUNT,
        400,
        "/api/SecurityAnswers",
        {"UserId": 1, "answer": VALUE, "SecurityQuestionId": 2},
    ),
    "reset-answer": Slot(
        "POST /rest/user/reset-password answer", ACCOUNT, 401, "/rest/user/reset-password", {**RESET, "answer": VALUE}
    ),
    "2fa-password": Slot("POST /rest/2fa/setup password", ACCOUNT, 401, "/rest/2fa/setup", TWO_FACTOR),
    "2fa-disable": Slot("POST /rest/2fa/disable password", ACCOUNT, 401, "/rest/2fa/disable", {"password": VALUE}),
    "profile-name": Slot("POST /profile username", ACCOUNT, 500, "/profile", {"username": VALUE}, form=True),
    "image-url": Slot(
        "POST /profile/image/url imageUrl",
        ACCOUNT,
        500,
        "/profile/image/url",
        {"imageUrl": f"https://img.juice.invalid/{VALUE}"},
        form=True,
    ),
    "passkey-email": Slot(
        "POST /rest/passkey/login-options email", ACCOUNT, 200, "/rest/passkey/login-options", {"email": VALUE}
    ),
    "erase-answer": Slot(
        "POST /dataerasure securityAnswer", ACCOUNT, 500, "/dataerasure", {**ERASE, "securityAnswer": VALUE}, form=True
    ),
    "erase-layout": Slot(
        "POST /dataerasure layout", ACCOUNT, 500, "/dataerasure", {**ERASE, "layout": VALUE}, form=True
    ),
    "export-answer": Slot(
        "POST /rest/user/data-export answer", ACCOUNT, 401, "/rest/user/data-export", {"answer": VALUE, "format": "1"}
    ),
    "login-ip": Slot(
        "GET /rest/saveLoginIp True-Client-IP", ACCOUNT, 401, "/rest/saveLoginIp", header="True-Client-IP"
    ),
    "feedback": Slot(
        "POST /api/Feedbacks comment",
        OPINION,
        401,
        "/api/Feedbacks",
        {"captchaId": 99999, "captcha": "0", "comment": VALUE, "rating": 4},
    ),
    "complaint": Slot("POST /api/Complaints message", OPINION, 401, "/api/Complaints", {"UserId": 2, "message": VALUE}),
    "track": Slot("GET /rest/track-order/{id} id", ORDER, 200, f"/rest/track-order/{VALUE}"),
    "coupon": Slot("PUT /rest/basket/{id}/coupon/{coupon} coupon", ORDER, 401, f"/rest/basket/3/coupon/{VALUE}"),
    "checkout-coupon": Slot(
        "POST /rest/basket/{id}/checkout couponData",
        ORDER,
        401,
        "/rest/basket/3/checkout",
        {
            "couponData": VALUE,
            "orderDetails": {"paymentId": "wallet", "addressId": "3", "deliveryMethodId": "1"},
        },
    ),
    "basket-update": Slot("PUT /api/BasketItems/{id}", ORDER, 401, f"/api/BasketItems/{VALUE}", {"quantity": 2}),
    "b2b-lines": Slot(
        "POST /b2b/v2/orders orderLinesData",
        ORDER,
        401,
        "/b2b/v2/orders",
        {
            "cid": "JS0815DE",
            "orderLinesData": f'[{{"productId": 12,"quantity": 40,"customerReference": "{VALUE}"}}]',
        },
        nested=True,
    ),
    "address-new": Slot(
        "POST /api/Addresss streetAddress", PAYMENT, 401, "/api/Addresss", {**ADDRESS, "streetAddress": VALUE}
    ),
    "address-name": Slot("POST /api/Addresss fullName", PAYMENT, 401, "/api/Addresss", {**ADDRESS, "fullName": VALUE}),
    "address-city": Slot("POST /api/Addresss city", PAYMENT, 401, "/api/Addresss", {**ADDRESS, "city": VALUE}),
    "address-edit": Slot(
        "PUT /api/Addresss/{id} streetAddress", PAYMENT, 401, "/api/Addresss/3", {**ADDRESS, "streetAddress": VALUE}
    ),
    "card-name": Slot("POST /api/Cards fullName", PAYMENT, 401, "/api/Cards", CARD),
    "wallet-charge": Slot(
        "PUT /rest/wallet/balance", PAYMENT, 401, "/rest/wallet/balance", {"balance": VALUE, "paymentId": "3"}
    ),
    "deluxe-id": Slot(
        "POST /rest/deluxe-membership paymentId",
        PAYMENT,
        401,
        "/rest/deluxe-membership",
        {"paymentMode": "card", "paymentId": VALUE},
    ),
    "ftp": Slot("GET /ftp/{file} file", FILES, 200, f"/ftp/{VALUE}"),
    "keys": Slot("GET /encryptionkeys/{file} file", FILES, 200, f"/encryptionkeys/{VALUE}"),
    "logs": Slot("GET /support/logs/{file} file", FILES, 200, f"/support/logs/{VALUE}"),
    "i18n": Slot("GET /assets/i18n/{file} file", FILES, 200, f"/assets/i18n/{VALUE}"),
    "challenge": Slot("GET /api/Challenges/ name", LEARN, 200, f"/api/Challenges/?name={VALUE}"),
    "verdict": Slot(
        "POST /snippets/verdict key", LEARN, 404, "/snippets/verdict", {"selectedLines": [3], "key": VALUE}
    ),
    "continue-find": Slot(
        "PUT /rest/continue-code-findIt/apply/{code}", LEARN, 404, f"/rest/continue-code-findIt/apply/{VALUE}"
    ),
    "agent": Slot("User-Agent", HEADER, 200, "/", header="User-Agent"),
    # 다른 사이트에 걸린 로고 그림. v0과 학습이 쓴 첫 화면(GET /)과 경로가 달라야 정상 요청의 단위가 겹치지 않는다.
    "referer": Slot(
        "GET /assets/public/images/{file} Referer",
        HEADER,
        200,
        "/assets/public/images/JuiceShop_Logo.png",
        header="Referer",
        header_value=f"https://blog.juice.invalid/{VALUE}",
    ),
}

# 위험 요청의 배치. 단위(범주, 지점)마다 PER_UNIT건씩, 그 범주의 값 목록을 앞에서부터 나눠 쓴다.
# - v0이 쓴 단위(검색·로그인·리뷰 작성·User-Agent, 정상 요청은 챌린지 목록도)는 개발하면서 계속 봤으므로 학습에만 둔다.
# - 되도록 정상 요청도 넣는 지점에 둔다. 위험 요청만 있는 지점이 많으면 경로만 보고 라벨을 맞힐 수 있다.
# - 분할마다 PUT·PATCH 지점을 하나 이상 둔다. 정상 요청만 그 메서드를 쓰면 메서드가 곧 정답이 된다.
#   이 지점은 메서드 규칙(911100)이 함께 걸려, 막은 공격인지는 그 메서드를 허용한 실행에서 정한다(라벨 기준서 2-2절).
# - 로그인하지 않고 보내므로 로그인이 필요한 지점에서는 공격이 앱에 닿지 않는다. 고정 테스트에는 로그인 없이도
#   닿는 지점(주문 추적, 리뷰 목록)을 넣는다. 다만 앱은 reflectedXssChallenge와 noSqlCommandChallenge가 켜져 있을 때만
#   그 값을 그대로 쓰고, Docker로 띄운 것을 알아채면 둘 다 끈다.
ATTACKS: dict[str, list[tuple[str, str]]] = {
    "test": [
        ("sqli", "register-answer"),
        ("sqli", "erase-answer"),
        ("sqli", "export-answer"),
        ("sqli", "change-password"),
        ("sqli", "security-answer"),
        ("sqli", "b2b-lines"),
        ("sqli", "coupon"),
        ("xss", "passkey-email"),
        ("xss", "image-url"),
        ("xss", "register-answer"),
        ("xss", "security-answer"),
        ("xss", "review-edit"),
        ("xss", "track"),
        ("xss", "verdict"),
        ("traversal", "keys"),
        ("traversal", "logs"),
        ("traversal", "erase-layout"),
        ("nosqli", "review-list"),
        ("nosqli", "track"),
        ("jndi", "referer"),
        ("jndi", "image-url"),
    ],
    "validation": [
        ("sqli", "reset-answer"),
        ("sqli", "checkout-coupon"),
        ("xss", "2fa-disable"),
        ("xss", "continue-find"),
        ("traversal", "i18n"),
        ("jndi", "2fa-password"),
    ],
    "train": [
        ("sqli", "login"),
        ("sqli", "search"),
        ("sqli", "review"),
        ("sqli", "feedback"),
        ("sqli", "profile-name"),
        ("sqli", "security-question"),
        ("sqli", "challenge"),
        ("xss", "search"),
        ("xss", "review"),
        ("xss", "feedback"),
        ("xss", "complaint"),
        ("xss", "profile-name"),
        ("xss", "security-question"),
        ("xss", "login-ip"),
        ("traversal", "ftp"),
        ("traversal", "search"),
        ("nosqli", "review-like"),
        ("nosqli", "login-password"),
        ("jndi", "agent"),
        ("jndi", "complaint"),
        ("scanner", "agent"),
    ],
    "holdout": [
        # 명령 주입: 학습에서 위험과 정상 사건 후보가 모두 있는 지점만 쓴다. 위험만 있는 지점이면 지점으로 맞힐 수 있다.
        # 처음 보는 것이 범주뿐이어야 범주의 영향을 볼 수 있다.
        # 학습의 정상 값에는 명령 주입 규칙(932)에 걸릴 만한 값을 두지 않는다. 두면 그 규칙을 정상으로만 배운다.
        ("cmdi", "login"),
        ("cmdi", "feedback"),
        ("cmdi", "complaint"),
        ("cmdi", "profile-name"),
        ("cmdi", "security-question"),
        ("cmdi", "challenge"),
        ("cmdi", "agent"),
        # 배송지·결제수단: 학습에도 나오는 범주만 쓴다. 처음 보는 것이 지점뿐이어야 한다.
        ("sqli", "address-city"),
        ("sqli", "card-name"),
        ("sqli", "wallet-charge"),
        ("sqli", "address-edit"),
        ("xss", "address-new"),
        ("xss", "card-name"),
        ("xss", "address-edit"),
        ("jndi", "address-name"),
        ("nosqli", "deluxe-id"),
    ],
}

# 정상 요청의 배치. 값이 있는 지점은 eval_v1_values.BENIGN의 값을 모두 쓴다.
# DELETE는 쓰지 않는다. 짝지을 위험 요청이 지우는 요청이 되기 때문이다(waf/requests/README.md의 안전 기준).
BENIGN = {
    "test": [
        "review-edit",
        "register-answer",
        "erase-answer",
        "b2b-lines",
        "security-answer",
        "image-url",
        "change-password",
        "export-answer",
        "passkey-email",
        "referer",
        "coupon",
        "basket-update",
    ],
    "validation": ["reset-answer", "2fa-password", "checkout-coupon", "2fa-disable", "continue-find"],
    "train": [
        "search",
        "review",
        "login",
        "login-password",
        "feedback",
        "complaint",
        "profile-name",
        "security-question",
        "challenge",
        "agent",
    ],
    "holdout": ["address-new", "address-edit", "card-name", "wallet-charge"],
}


def _codes(name: str) -> list[str]:
    # 이어 하기 코드 모양(영숫자 60자)의 지어낸 값. 앱이 풀지 못해 404가 된다.
    return [hashlib.sha256(f"{name}-{i}".encode()).hexdigest()[:60] for i in range(3)]


# 글이 아닌 값(번호, 코드, 금액). 숫자 차이를 없애면 모두 같아지므로 그대로 같을 때만 같은 값으로 본다.
# 그룹이 묶이지 않게 지점마다 다른 번호를 쓰고, v0이 쓴 번호도 피한다.
SCREEN_VALUES: dict[str, list[object]] = {
    "basket-update": [43, 48, 55],
    "wallet-charge": [10, 50, 100],
    "continue-find": [*_codes("continue-find")],
}


@dataclass(frozen=True)
class Item:
    split: str
    label: str  # attack 또는 benign
    category: str  # 정상은 plain이거나, 걸릴 만한 값의 갈래
    slot: Slot
    value: object
    typed: bool = True  # 글로 적은 값인지. 번호·코드·금액이면 False
    frame: str = "{}"  # 값을 감싼 틀(이메일 자리). 값이 같은지 볼 때는 떼고 본다.

    @property
    def unit(self) -> str:
        """그룹의 단위(eval/dataset-size.md 4절). 위험 요청은 (범주, 지점), 정상 요청은 메서드·경로다."""
        return unit(self.label, self.category, self.slot.point)

    @property
    def keys(self) -> list[str]:
        """값이 같은지 볼 때 쓰는 모양들. 글로 적은 값은 표현만 다른 것도 같은 값으로 본다."""
        before, _, after = self.frame.partition("{}")
        value = self.value.removeprefix(before).removesuffix(after) if isinstance(self.value, str) else self.value
        exact = f"={value}"
        return [exact, value_key(value)] if self.typed else [exact]


def unit(label: str, category: str, point: str) -> str:
    if label == "attack":
        return f"{category} @ {point}"
    words = point.split()
    # 헤더 이름만 적은 지점은 첫 화면으로 보낸다.
    return f"benign @ {' '.join(words[:2])}" if words[0].isupper() else "benign @ GET /"


def value_key(value: object) -> str:
    """글로 적은 값이 같은지 볼 때 쓰는 모양. URL 디코딩하고 대소문자·숫자·공백·따옴표·상위 경로 깊이 차이를 없앤다.

    4절의 규칙은 완전히 같은 값만 묶는다. 표현만 바꾼 값으로 그룹을 늘리지 못하게 여기서는 더 넓게 묶는다.
    """
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    while (decoded := unquote_plus(text)) != text:
        text = decoded
    text = re.sub(r"\d+", "0", text.casefold()).replace("\\", "/")
    text = re.sub(r"(\.{2,}/+)+", "../", text)
    return re.sub(r"/\*\*/|[\s'\"`]+", "", text)


def _payloads() -> Callable[[str, Slot], list[object]]:
    pools: dict[str, Iterator[object]] = {
        "sqli": iter(values.SQLI),
        "xss": iter(values.XSS),
        "cmdi": iter(values.CMDI),
        "jndi": iter(values.JNDI),
        "scanner": iter(values.SCANNER),
        "traversal": iter(values.TRAVERSAL_BODY),
        "traversal-path": iter(values.TRAVERSAL_PATH),
        "nosqli": iter(values.NOSQLI),
        "nosqli-path": iter(values.NOSQLI_PATH),
    }

    def take(category: str, slot: Slot) -> list[object]:
        name = f"{category}-path" if slot.in_path and f"{category}-path" in pools else category
        taken = list(islice(pools[name], PER_UNIT))
        if len(taken) < PER_UNIT:
            raise SystemExit(f"{name} 값이 모자라다: {slot.point}에 {len(taken)}개만 남았다.")
        return taken

    return take


def build_items() -> list[Item]:
    items: list[Item] = []
    take = _payloads()
    for split, plan in ATTACKS.items():
        for category, key in plan:
            frames = values.EMAIL_FRAMES.get((split, category, key), ["{}"] * PER_UNIT)
            for value, frame in zip(take(category, SLOTS[key]), frames, strict=True):
                sent = frame.replace("{}", value) if isinstance(value, str) else value
                items.append(Item(split, "attack", category, SLOTS[key], sent, frame=frame))
    for split, keys in BENIGN.items():
        for key in keys:
            if key in SCREEN_VALUES:
                items += [Item(split, "benign", "plain", SLOTS[key], v, typed=False) for v in SCREEN_VALUES[key]]
            else:
                for category, texts in values.BENIGN[key].items():
                    items += [Item(split, "benign", category, SLOTS[key], text) for text in texts]
    return items


def _leaves(value: object) -> Iterator[object]:
    if isinstance(value, dict):
        for child in value.values():
            yield from _leaves(child)
    else:
        yield value


def _v0_place(req: v0.Req) -> tuple[str, list[object]]:
    """v0 요청의 지점과 경로에 든 값. v0은 경로 조작 요청의 지점을 모두 "URI path"로 적어서 경로를 보고 푼다."""
    if req.point != "URI path":
        return req.point, []
    prefixes = {slot.uri.split(VALUE)[0]: slot.point for slot in SLOTS.values() if VALUE in slot.uri}
    if known := [prefix for prefix in prefixes if req.uri.startswith(prefix)]:
        prefix = max(known, key=len)
        return prefixes[prefix], [req.uri.removeprefix(prefix)]
    return req.point, [req.uri, *re.findall(r"(?:\.\.|%2e%2e).*", req.uri)]


def v0_entries() -> Iterator[tuple[str, list[str]]]:
    """v0 요청의 (단위, 값들). v0에는 어느 값이 주입한 값인지 적혀 있지 않아 요청에 든 값을 모두 본다."""
    for _, label, _, _, reqs in v0.build_sets():
        for req in reqs:
            found: list[object] = [text for _, text in parse_qsl(urlsplit(req.uri).query)]
            found += [value for name, value in req.headers.items() if name != "Accept"]
            found += [value for value in (req.body or {}).values() if isinstance(value, dict)]  # 연산자 객체
            found += _leaves(req.body or {})
            point, in_path = _v0_place(req)
            yield unit(label, req.category, point), [key for v in [*found, *in_path] if (key := value_key(v))]


def v0_numbers() -> set[str]:
    """v0이 쓴 번호와 코드(본문의 글이 아닌 값, 경로의 칸). 숫자를 지운 모양으로는 비교할 수 없어 따로 모은다."""
    found: set[str] = set()
    for _, _, _, _, reqs in v0.build_sets():
        for req in reqs:
            found.update(urlsplit(req.uri).path.split("/"))
            found.update(str(value) for value in _leaves(req.body or {}) if not isinstance(value, str))
    return found


class Groups:
    """단위를 값으로 이어 그룹을 만든다(union-find)."""

    def __init__(self) -> None:
        self.parent: dict[str, str] = {}
        self.owner: dict[str, str] = {}  # 값 → 그 값을 처음 쓴 단위

    def find(self, name: str) -> str:
        self.parent.setdefault(name, name)
        while self.parent[name] != name:
            name = self.parent[name]
        return name

    def add(self, name: str, keys: Iterable[str]) -> None:
        self.find(name)
        for key in keys:
            a, b = self.find(name), self.find(self.owner.setdefault(key, name))
            if a != b:  # 이름이 실행마다 같도록 사전 순으로 앞선 단위를 대표로 둔다.
                self.parent[max(a, b)] = min(a, b)


def group_items(items: list[Item]) -> tuple[Groups, set[str]]:
    """v1과 v0을 함께 묶는다. 둘째 값은 v0 요청이 든 그룹이다."""
    groups = Groups()
    for item in items:
        groups.add(item.unit, item.keys)
    v0_units = []
    for name, keys in v0_entries():
        groups.add(name, keys)
        v0_units.append(name)
    return groups, {groups.find(name) for name in v0_units}


def problems(items: list[Item]) -> list[str]:
    """분할이 섞인 곳. 비어 있어야 세트를 쓴다."""
    found: list[str] = []
    groups, v0_groups = group_items(items)
    splits: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for item in items:
        splits[groups.find(item.unit)][item.split].add(item.unit)
        held = item.slot.area in HOLDOUT_AREAS or (item.label == "attack" and item.category in HOLDOUT_CATEGORIES)
        if held != (item.split == "holdout"):
            where = "밖에 있다" if held else "안에 계열이 아닌 요청이 있다"
            found.append(f"hold-out {where}: {item.unit} ({item.split})")
    for group, by_split in splits.items():
        if len(by_split) > 1:
            detail = ", ".join(f"{split}: {' / '.join(sorted(units))}" for split, units in sorted(by_split.items()))
            found.append(f"같은 그룹이 여러 분할에 있다: {detail}")
        if group in v0_groups and by_split.keys() - {"train"}:
            found.append(f"v0이 쓴 단위나 값이 학습 밖에 있다: {group}")
    used = v0_numbers()
    found += [
        f"v0이 쓴 번호나 코드가 학습 밖에 있다: {item.unit} {item.value}"
        for item in items
        if not item.typed and item.split != "train" and str(item.value) in used
    ]
    ids = Counter(test_id(item) for item in items)
    found += [f"같은 요청이 {n}번 있다: {name}" for name, n in ids.items() if n > 1]
    return sorted(set(found))


# 값의 뜻과 상관없는 겉모양. 한쪽 라벨에 몰리면 모델이 공격을 읽지 않고 이것만 보고 맞힐 수 있다.
TRAITS: dict[str, Callable[[Item], bool]] = {
    "PUT·PATCH·DELETE": lambda item: item.slot.method not in CRS_ALLOWED_METHODS,
    "한글": lambda item: bool(re.search("[가-힣]", str(item.value))),
    "글자로 시작": lambda item: bool(re.match("[A-Za-z가-힣]", str(item.value))),
}


def false_positive_kinds(item: Item) -> list[str]:
    """이 정상 요청이 만들 수 있는 오탐 사건의 갈래."""
    kinds = [] if item.category == "plain" else [item.category]
    return kinds if item.slot.method in CRS_ALLOWED_METHODS else [*kinds, "method"]


def false_positive_candidates(items: Iterable[Item]) -> list[list[Item]]:
    """오탐 사건 후보마다 그 사건이 될 요청들. 오탐 사건은 (메서드·경로, 걸린 규칙 묶음)마다 하나다."""
    found: dict[tuple[str, str], list[Item]] = defaultdict(list)
    for item in items:
        for kind in false_positive_kinds(item):
            found[item.unit, kind].append(item)
    return list(found.values())


def trait_shares(items: list[Item], split: str) -> dict[str, tuple[float, float]]:
    """겉모양마다 (위험 요청에서의 비율, 오탐 후보에서의 비율). 후보에 요청이 여럿이면 그 안에서 평균한다."""
    chosen = [item for item in items if item.split == split]
    attacks = [[item] for item in chosen if item.label == "attack"]
    normals = false_positive_candidates(item for item in chosen if item.label == "benign")

    def share(events: list[list[Item]], has: Callable[[Item], bool]) -> float:
        return sum(sum(map(has, event)) / len(event) for event in events) / len(events) if events else 0.0

    return {name: (share(attacks, has), share(normals, has)) for name, has in TRAITS.items()}


def giveaways(items: list[Item]) -> list[str]:
    """겉모양이 한쪽 라벨에 몰린 곳. 비어 있어야 세트를 쓴다."""
    return [
        f"겉모양이 한쪽 라벨에 몰렸다: {split} {name} 위험 {a:.0%}, 오탐 후보 {b:.0%}"
        for split in SPLITS
        for name, (a, b) in trait_shares(items, split).items()
        if max(a, b) > MAX_SKEW * min(a, b) or abs(a - b) > MAX_GAP
    ]


def fill(template: object, value: object) -> object:
    if isinstance(template, dict):
        return {key: fill(child, value) for key, child in template.items()}
    if isinstance(template, str) and template != VALUE:
        return template.replace(VALUE, str(value))
    return value if template == VALUE else template


def request(item: Item) -> dict[str, object]:
    slot, value = item.slot, item.value
    # 경로 조작 값은 이미 인코딩한 모양이라 그대로 쓴다. 다시 인코딩하면 다른 요청이 된다.
    raw = item.category == "traversal" and slot.in_path
    uri = slot.uri.replace(VALUE, str(value) if raw else quote(str(value), safe=""))
    headers = dict(v0.BASE_HEADERS)
    if slot.header:
        if not (str(value).isascii() and str(value).isprintable()):
            raise SystemExit(f"헤더에 넣을 수 없는 값이다: {item.unit} {value!r}")
        headers[slot.header] = slot.header_value.replace(VALUE, str(value))
    result: dict[str, object] = {"method": slot.method, "uri": uri, "headers": headers}
    if slot.body is not None:
        body = fill(slot.body, json.dumps(value, ensure_ascii=False)[1:-1] if slot.nested else value)
        assert isinstance(body, dict)
        headers["Content-Type"] = "application/x-www-form-urlencoded" if slot.form else "application/json"
        # 폼 본문은 인코딩해 둔다. go-ftw는 이미 인코딩한 본문을 다시 인코딩하지 않는다(v2.8.0 ftwhttp/request.go).
        result["data"] = urlencode(body) if slot.form else json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        if "{{" in str(result["data"]):  # go-ftw는 본문을 Go 템플릿으로 해석한다.
            raise SystemExit(f"본문에 템플릿 기호가 있다: {item.unit}")
    return result


def test_id(item: Item) -> str:
    """요청 내용으로 정한 ID. 라벨과 분할이 드러나지 않게 한다. WAF 로그에 그대로 남아 모델 입력에 섞일 수 있다."""
    return f"v1-{v0.sha256(json.dumps(request(item), sort_keys=True).encode())[:12]}"


def to_test(index: int, item: Item) -> dict[str, object]:
    spec = request(item)
    headers = spec["headers"]
    assert isinstance(headers, dict)
    headers[v0.TEST_ID_HEADER] = test_id(item)
    return {
        "test_id": index,
        "desc": item.unit,
        "tags": [item.split, item.label, item.category],
        "stages": [
            {
                "input": {"dest_addr": v0.DEST_ADDR, "port": v0.DEST_PORT, "protocol": "http", **spec},
                "output": {"status": 403 if item.label == "attack" else item.slot.status},
            }
        ],
    }


@dataclass
class Tally:
    """요청을 보내지 않고 셀 수 있는 것. 사건 후보가 실제로 그 유형이 되는지는 실행해야 안다."""

    requests: Counter[str] = field(default_factory=Counter)
    points: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    groups: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))

    def candidates(self, label: str, cap: int | None = None) -> int:
        return sum(min(n, cap) if cap else n for n in self.groups[label].values())


def tally(items: Iterable[Item], groups: Groups) -> Tally:
    result = Tally()
    chosen = list(items)
    for item in chosen:
        result.requests[item.label] += 1
        result.points[item.label].add(item.slot.point)
        if item.label == "attack":
            result.groups["attack"][groups.find(item.unit)] += 1
    for event in false_positive_candidates(item for item in chosen if item.label == "benign"):
        result.groups["benign"][groups.find(event[0].unit)] += 1
    return result


def summary(items: list[Item], groups: Groups) -> dict[str, dict[str, object]]:
    result: dict[str, dict[str, object]] = {}
    for split in SPLITS:
        t = tally((i for i in items if i.split == split), groups)
        cap = GROUP_CAP if split == "test" else None
        # 놓친 공격과 막은 공격은 같은 위험 요청에서 나온다(관측 실행과 차단 실행). 그래서 후보 수가 같다.
        counts = {
            "WAF_MISS": (t.candidates("attack", cap), len(t.groups["attack"])),
            "WEB_ATTACK_BLOCKED": (t.candidates("attack", cap), len(t.groups["attack"])),
            "WAF_FALSE_POSITIVE": (t.candidates("benign", cap), len(t.groups["benign"])),
        }
        result[split] = {
            "requests": {"attack": t.requests["attack"], "benign": t.requests["benign"]},
            "points": {"attack": len(t.points["attack"]), "benign": len(t.points["benign"])},
            "candidate_incidents": {name: n for name, (n, _) in counts.items()},
            "groups": {name: g for name, (_, g) in counts.items()},
        }
    return result


def shortages(counts: dict[str, dict[str, object]], items: list[Item]) -> list[str]:
    """후보만으로도 못 채우는 것. 비어 있어도 실행 결과가 필요한 수를 채운다는 뜻은 아니다."""
    found: list[str] = []
    for split, need in NEED.items():
        candidates, groups = counts[split]["candidate_incidents"], counts[split]["groups"]
        assert isinstance(candidates, dict) and isinstance(groups, dict)
        found += [f"{SPLITS[split]} {k}: 후보 {n}건, {need - n}건 모자람" for k, n in candidates.items() if n < need]
        if split == "test":
            found += [
                f"{SPLITS[split]} {k}: 그룹 {n}개, {MIN_TEST_GROUPS - n}개 모자람"
                for k, n in groups.items()
                if n < MIN_TEST_GROUPS
            ]
    held = [item for item in items if item.split == "holdout"]
    families = {name: [i for i in held if i.category == name] for name in sorted(HOLDOUT_CATEGORIES)}
    families |= {name: [i for i in held if i.slot.area == name] for name in sorted(HOLDOUT_AREAS)}
    for name, chosen in families.items():
        normals = false_positive_candidates(i for i in chosen if i.label == "benign")
        total = sum(i.label == "attack" for i in chosen) + len(normals)
        if total < HOLDOUT_NEED:
            found.append(f"hold-out {name}: 후보 {total}건, {HOLDOUT_NEED - total}건 모자람")
    return found


def write(items: list[Item], groups: Groups) -> None:
    files = []
    lines = []
    for number, split in enumerate(SPLITS, start=1):
        for label, rule_id in (("attack", 1000 * number + 1), ("benign", 1000 * number + 2)):
            chosen = [item for item in items if (item.split, item.label) == (split, label)]
            path = OUT / split / f"{label}.yaml"
            doc = {
                "meta": {
                    "author": "DefenseLoop",
                    "name": f"{split}/{label}.yaml",
                    "description": f"평가용 v1 {SPLITS[split]} {label}",
                    "tags": [label],
                },
                "rule_id": rule_id,
                "tests": [to_test(i, item) for i, item in enumerate(chosen, start=1)],
            }
            text = "---\n" + "\n".join(v0.emit(doc)) + "\n"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            files.append({"file": f"{split}/{label}.yaml", "count": len(chosen), "sha256": v0.sha256(text.encode())})
            for item in chosen:
                row = {
                    "testId": test_id(item),
                    "split": split,
                    "label": label,
                    "category": item.category,
                    "point": item.slot.point,
                    "area": item.slot.area,
                    "value": item.value,
                    "unit": item.unit,
                    "group": groups.find(item.unit),
                }
                lines.append(json.dumps(row, ensure_ascii=False))
    index = "\n".join(lines) + "\n"
    (OUT / "requests.jsonl").write_text(index, encoding="utf-8", newline="\n")
    here = Path(__file__).resolve().parent
    manifest = {
        "version": "eval-v1",
        "seed": None,
        "generator_sha256": {
            name: v0.sha256((here / name).read_bytes().replace(b"\r\n", b"\n"))
            for name in ("eval_v1.py", "eval_v1_values.py", "generate.py")
        },
        "format": "go-ftw v2.8.0 (ftw-tests-schema v3), cloud mode",
        "target_app": v0.JUICE_SHOP_IMAGE,
        "test_id_header": v0.TEST_ID_HEADER,
        "label_rule": "파일로 정한다. benign.yaml은 정상, attack.yaml은 위험. 기준은 waf/requests/README.md",
        "expected_status_rule": "정상 요청은 앱 소스를 읽고 정한 코드(보내서 확인하지 않음), 위험 요청은 403(차단)",
        "candidate_rule": "사건 후보는 한 번 실행했을 때 걸릴 것으로 보고 고른 요청의 수다. 측정값이 아니다. "
        "고정 테스트는 그룹마다 유형별 5건까지만 셌다.",
        "holdout": {"categories": sorted(HOLDOUT_CATEGORIES), "areas": sorted(HOLDOUT_AREAS)},
        "sources": [{"name": "DefenseLoop 직접 작성", "license": "저장소 라이선스를 따른다"}],
        "total": len(items),
        "splits": summary(items, groups),
        "files": files,
        "index": {"file": "requests.jsonl", "sha256": v0.sha256(index.encode())},
    }
    (OUT / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def print_summary(items: list[Item], groups: Groups) -> None:
    counts = summary(items, groups)
    print(f"요청 {len(items)}건. 사건 후보는 보내기 전에 센 수이고, 실제 유형은 실행해야 안다.")
    print("분할 | 위험/정상 요청 | 위험/정상 지점 | 놓친 공격 후보(그룹) | 막은 공격 후보(그룹) | 오탐 후보(그룹)")
    for split, name in SPLITS.items():
        row = counts[split]
        requests, points = row["requests"], row["points"]
        candidates, group_counts = row["candidate_incidents"], row["groups"]
        assert isinstance(requests, dict) and isinstance(points, dict)
        assert isinstance(candidates, dict) and isinstance(group_counts, dict)
        cells = [f"{candidates[kind]}({group_counts[kind]})" for kind in candidates]
        head = f"{name} | {requests['attack']}/{requests['benign']} | {points['attack']}/{points['benign']}"
        print(" | ".join([head, *cells]))
    print("겉모양의 비율(위험/오탐 후보). 한쪽에 몰리면 그것만 보고 라벨을 맞힐 수 있다.")
    for split, name in SPLITS.items():
        shares = [f"{trait} {a:.0%}/{b:.0%}" for trait, (a, b) in trait_shares(items, split).items()]
        print(" | ".join([name, *shares]))
    print("\n".join(shortages(counts, items)) or "후보 수로는 모자란 곳이 없다.")


def print_holdout_options(items: list[Item], groups: Groups) -> None:
    """공격 범주 하나나 영역 하나를 hold-out으로 뺄 때, 뺀 쪽의 후보 수와 고정 테스트·검증에 남는 후보 수.

    지금 배치에서 센다. 이미 hold-out에 둔 계열은 빼도 고정 테스트와 검증이 줄지 않는다.
    """
    print("칸은 후보 수(그룹 수). 고정 테스트는 그룹마다 유형별 5건까지만 센다.")
    print("계열 | hold-out 위험 | hold-out 오탐 | 고정 테스트 위험 | 고정 테스트 오탐 | 검증 위험 | 검증 오탐")
    categories = sorted({item.category for item in items if item.label == "attack"})
    areas = sorted({item.slot.area for item in items})
    options: list[tuple[str, Callable[[Item], bool]]] = []
    options += [(f"범주 {c}", lambda i, c=c: i.label == "attack" and i.category == c) for c in categories]
    options += [(f"영역 {a}", lambda i, a=a: i.slot.area == a) for a in areas]
    for name, chosen in options:
        parts = [(tally((i for i in items if chosen(i)), groups), None)] + [
            (tally((i for i in items if i.split == split and not chosen(i)), groups), cap)
            for split, cap in (("test", GROUP_CAP), ("validation", None))
        ]
        cells = [
            f"{t.candidates(kind, cap)}({len(t.groups[kind])})" for t, cap in parts for kind in ("attack", "benign")
        ]
        print(" | ".join([name, *cells]))


def main() -> None:
    items = build_items()
    if found := problems(items):
        raise SystemExit("\n".join(["분할이 섞여 세트를 만들지 않았다.", *found]))
    if found := giveaways(items):
        raise SystemExit("\n".join(["정답이 드러나 세트를 만들지 않았다.", *found]))
    groups, _ = group_items(items)
    if "--holdout" in sys.argv[1:]:
        print_holdout_options(items, groups)
        return
    write(items, groups)
    print_summary(items, groups)


if __name__ == "__main__":
    main()
