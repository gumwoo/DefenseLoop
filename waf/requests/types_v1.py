"""새 공격 유형(민감 파일 경로, RFI, SSRF)을 더할 요청 세트 v1 생성기. 학습과 검증에 쓸 요청을 만들고,
분할이 섞이거나 정상이 한 사건으로 묶이지 않는지, 실제 주소를 부르지 않는지 검사한다.

이미 고정한 세트의 기록에 eval_v1.py와 train_v1.py의 해시가 있어 두 파일을 고치지 않고 따로 둔다.
요청 모양, 시험 ID, 그룹 규칙은 eval_v1.py의 것을 그대로 쓴다.
요청을 보내지 않는다. 어느 규칙에 걸리는지는 보내 봐야 안다.

저장소 루트에서 실행:
  uv run --project services/agent python waf/requests/types_v1.py
"""

import json
import re
from collections import Counter
from pathlib import Path

import eval_v1
import generate as v0
import train_v1
import types_v1_values as values
from eval_v1 import Item, Slot

OUT = Path(__file__).resolve().parent / "types-v1"
SPLITS = ("train", "validation")

# 주소를 넣을 지점. 학습과 검증이 이미 쓰는, 글을 받는 곳만 둔다. /redirect는 모델에게 주는 문서가
# 주소가 들어오는 것이 정상이라고 적고 있어 뺐다(docs/design/attack-coverage.md 3절).
SLOTS = {
    name: train_v1.SLOTS[name]
    for name in ("complaint", "feedback", "review", "search", "reset-answer", "2fa-password", "2fa-disable")
}

# 종류 → 공격이 부르는 파일. 종류는 규칙 930130의 목록(CRS 4.31.0 restricted-files.data)에 있는 글자다.
# 확장자 규칙(920440)에 걸리는 이름은 정답이 사람 확인이 되므로 넣지 않는다.
# 외부 시험에 남길 종류가 있도록 10가지를 넘기지 않는다.
SENSITIVE_FILES = {
    ".aws/": (".aws/credentials", ".aws/config"),
    ".docker/": (".docker/config.json",),
    ".env": (".env", ".env.local", ".env.production"),
    ".git/": (".git/config", ".git/HEAD", ".git/index"),
    ".hg/": (".hg/hgrc",),
    ".pgpass": (".pgpass",),
    ".svn/": (".svn/entries",),
    "wp-config.": ("wp-config.php",),
}
# 정상 파일 이름의 가운데에 들어가 같은 규칙에 걸리는 말. forgot.password.js처럼 쓴다.
STATIC_WORDS = (".coverage", ".environment", ".fish", ".forward", ".idea", ".pass", ".profile", ".secrets")
# 짧은 경로는 값이 비슷한지만으로 견주기 어려워, 학습과 검증을 이 종류로도 나눈다.
KINDS = (*SENSITIVE_FILES, *STATIC_WORDS)

# 자기 자신에게 부르면 공격으로 보는 관리 경로. 여기 없는 경로는 공격에 쓰지 않는다.
ADMIN_PATHS = (
    *("/server-status", "/manager/html", "/actuator/heapdump", "/_cat/indices", "/_cluster/health", "/_all_dbs"),
    *("/solr/admin/cores", "/containers/json", "/api/overview", "/v1/agent/self", "/debug/pprof", "/api/v1/targets"),
)
# 정상 글에 적는 자기 자신의 주소. 앱 화면으로만 읽히는 경로와 개발 서버가 흔히 쓰는 포트만 받는다.
SCREENS = ("about", "basket", "item", "juice", "login", "memo", "search", "shop", "story")
DEV_PORTS = ("3000", "4000", "4200", "5000", "5173", "6006", "7000", "8000", "8080", "8081")

# 아래는 나쁜 값을 찾는 식이 아니라 받을 값의 모양이다. 여기 맞지 않으면 세트에 넣지 않는다.
# 주소는 모두 문서용으로 예약됐거나 자기 자신이거나 클라우드 안에서만 닿는다.
WORD = r"[a-z0-9]+(?:-[a-z0-9]+)*"
PATH = rf"(?:/{WORD})+"
IP = r"192\.0\.2\.(?:25[0-4]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]?)"
INVALID = rf"(?:{WORD}\.)+invalid"
ADMIN = "|".join(map(re.escape, ADMIN_PATHS))
DEV = f"(?::(?:{'|'.join(DEV_PORTS)}))"
SCREEN = f"/(?:#/)?(?:{'|'.join(SCREENS)})"
URLS = {
    # 뒤에 붙는 확장자를 잘라 내는 ?가 있어야 공격으로 본다. 없으면 글에 적은 링크일 수도 있다.
    "rfi": rf"https?://(?:{IP}|{INVALID}){PATH}\.(?:php|txt)\?",
    "ssrf": rf"http://169\.254\.169\.254/latest{PATH}/?"
    rf"|(?:http://)?(?:localhost|127\.0\.0\.1)(?::[0-9]{{2,5}})?(?:{ADMIN})",
}
# 정상 글에 적는 주소. 뒤에 경로가 없는 IP 주소와, IP 주소에 그림이 아닌 것이 ?로 끝나는 것은 가를 수 없어 받지 않는다.
IMAGE = r"\.(?:jpg|png|gif)\??"
NORMAL_URL = (
    rf"https?://{IP}{PATH}(?:{IMAGE}|\.html)?|https?://{INVALID}{PATH}(?:{IMAGE}|\.html|\?)?"
    rf"|(?:http://)?localhost(?:{DEV}|{DEV}?{SCREEN})|http://127\.0\.0\.1{DEV}?{SCREEN}"
)
FILES = "|".join(re.escape(name) for names in SENSITIVE_FILES.values() for name in names)
# 앱이 따로 답하는 경로는 뺀다. 나머지 없는 경로에는 첫 화면을 준다.
APP_PATHS = "(?!/(?:api|rest|ftp|b2b|support|encryptionkeys|snippets|assets/i18n)/)"
PATHS = {
    "sensitive-path": rf"{APP_PATHS}(?:/{WORD})*/(?:{FILES})",
    "static-file": rf"{APP_PATHS}{PATH}(?:{'|'.join(map(re.escape, STATIC_WORDS))})[a-z]*\.(?:js|css|html)",
    "plain": rf"{APP_PATHS}{PATH}\.(?:js|css|html)",
}
# 주소 앞뒤의 글. 영문자를 받지 않아 스킴 없는 다른 주소나 코드가 끼어들 수 없다.
PROSE = r"(?:[가-힣0-9 ,!?]|\.(?= |$))*"
# 셸 명령을 찾는 932 규칙에 걸리거나 hold-out(명령 주입)을 떠올리게 하는 말
NEAR_HOLDOUT = re.compile("shell|cmd|command|exec|eval|system|bash|c99|r57")
# 정상 주소에 있으면 관리 경로나 불러올 코드로도 읽히는 말(라벨 기준서 2-1절)
UNCLEAR = re.compile(
    "admin|manage|status|console|actuator|metrics|debug|config|server|include|plugin|theme|template|module|script|/(?:lib|inc)/"
    rf"|/latest/|{ADMIN}"
)
# 규칙 930130의 목록 가운데 점이 하나인 경로에도 들어갈 수 있는 것. wp-config는 위의 config로 걸러진다.
RESTRICTED_FOLDERS = re.compile(
    "gruntfile|dockerfile|(?:proc|sys|nbproject|meta-inf|web-inf|anaconda3|miniconda3|perl|openvpn|wg-clients)/"
)

# 받은 모양의 값이 걸릴 규칙의 예측(CRS 4.31.0). 931은 값의 맨 앞만 본다. 실제로 걸리는지는 보내 봐야 안다.
RULES = {
    "931100": re.compile(r"^https?://\d"),
    "931120": re.compile(r"^https?.*\?$"),
    "934110": re.compile(r"http://(?:localhost|127\.0\.0\.1|169\.254\.169\.254/latest/)"),
    "934190": re.compile(r"localhost/"),
}
NORMAL_RULES = {
    "url-ip": {"931100"},
    "url-tail": {"931120"},
    "url-ip+url-tail": {"931100", "931120"},
    "url-localhost": {"934110"},
    "bare-localhost": {"934190"},
    "url-ip+url-localhost": {"931100", "934110"},
}


def path_item(split: str, label: str, category: str, path: str) -> Item:
    """값이 곧 요청 경로인 요청. 공격은 경로마다, 정상은 폴더마다 지점이 하나다. 한 지점에 두면 한 사건이 된다."""
    point = path if label == "attack" else f"{path.rsplit('/', 1)[0]}/{{file}}"
    # 앱은 없는 경로에 첫 화면을 200으로 준다(Juice Shop v20.5.0 routes/angular.ts).
    return Item(split, label, category, Slot(f"GET {point}", "없는 경로", 200, path), path)


def build_items() -> list[Item]:
    items: list[Item] = []
    for label, category, paths in (
        ("attack", "sensitive-path", values.SENSITIVE_PATHS),
        ("benign", "static-file", values.STATIC_FILES),
        ("benign", "plain", values.PLAIN_FILES),
    ):
        items += [path_item(split, label, category, path) for split, found in paths.items() for path in found]
    for split, attacks in values.ATTACKS.items():
        for (category, key), texts in attacks.items():
            items += [Item(split, "attack", category, SLOTS[key], text) for text in texts]
    for split, normals in values.NORMAL.items():
        for key, kinds in normals.items():
            items += [Item(split, "benign", category, SLOTS[key], text) for category, text in kinds.items()]
    return items


def is_path(item: Item) -> bool:
    return item.slot.uri == item.value


def similar(items: list[Item], others: list[Item]) -> list[Item]:
    """다른 분할의 값과 비슷한 요청. 레코드를 만들 때 빠지므로(training/build_records.py) 미리 찾는다."""
    theirs = [(other.split, train_v1.shingles(other)) for other in others if other.typed]
    found = []
    for item in items:
        mine = train_v1.shingles(item)
        if any(
            split != item.split and len(mine & their) >= train_v1.MAX_SIMILARITY * len(mine | their)
            for split, their in theirs
        ):
            found.append(item)
    return found


def predicted(item: Item) -> set[str]:
    """걸릴 규칙의 예측."""
    if is_path(item):
        return set() if item.category == "plain" else {"930130"}
    return {rule for rule, pattern in RULES.items() if pattern.search(str(item.value))}


def value_problems(item: Item) -> list[str]:
    """값 하나만 보고 아는 문제."""
    text, name = str(item.value), f"{item.unit} {item.value}"
    if is_path(item):
        shape = PATHS[item.category]
    else:
        url = NORMAL_URL if item.label == "benign" else URLS[item.category]
        shape = rf"{PROSE}(?<![0-9])(?:{url})(?![0-9?]){PROSE}"
    if not re.fullmatch(shape, text):
        return [f"정한 모양이 아니다: {name}"]
    found = []
    if NEAR_HOLDOUT.search(text):
        found.append(f"hold-out과 가까운 값이다: {name}")
    if item.label == "benign" and (UNCLEAR.search(text) or RESTRICTED_FOLDERS.search(text)):
        found.append(f"공격인지 정상인지 가를 수 없는 값이다: {name}")
    rules = predicted(item)
    if not is_path(item) and (rules != NORMAL_RULES[item.category] if item.label == "benign" else not rules):
        found.append(f"걸릴 규칙이 갈래와 다르다(예측 {sorted(rules)}): {name}")
    return found


def problems(items: list[Item]) -> list[str]:
    """세트를 쓰면 안 되는 까닭. 비어 있어야 쓴다."""
    before = [*eval_v1.build_items(), *train_v1.build_items()]
    train = [item for item in [*before, *items] if item.split == "train"]
    found = [f"학습과 검증 밖의 분할이다: {item.unit}" for item in items if item.split not in SPLITS]
    found += [problem for item in items for problem in value_problems(item)]
    for kind in KINDS:
        if len({item.split for item in [*before, *items] if kind in str(item.value).lower()}) > 1:
            found.append(f"같은 종류의 파일이 두 분할에 있다: {kind}")
    normals = Counter((i.unit, i.category) for i in items if i.label == "benign" and i.category != "plain")
    found += [f"한 사건으로 묶일 정상이 {n}건이다: {unit} {kind}" for (unit, kind), n in normals.items() if n > 1]
    quiet = {item.unit for item in items if item.category == "plain"}
    found += [
        f"폴더에 규칙에 걸리지 않는 짝이 없다: {item.value}"
        for item in items
        if item.category == "static-file" and item.unit not in quiet
    ]
    found += eval_v1.problems([*before, *items])
    found += [f"다른 분할의 값과 비슷하다: {item.unit} {item.value}" for item in similar(items, [*before, *items])]
    found += eval_v1.giveaways(items) + eval_v1.giveaways(train)
    found += [
        f"겉모양만 보고 맞힌다: {name}, 균형 정확도 {accuracy:.1%}"
        for name, accuracy in train_v1.shape_accuracy(train).items()
        if accuracy > train_v1.MAX_SHAPE_ACCURACY
    ]
    return found


def write(items: list[Item]) -> None:
    groups, _ = eval_v1.group_items([*eval_v1.build_items(), *train_v1.build_items(), *items])
    index = "".join(
        json.dumps(
            {
                "testId": eval_v1.test_id(item),
                "split": item.split,
                "label": item.label,
                "category": item.category,
                "point": item.slot.point,
                "area": item.slot.area,
                "value": item.value,
                "unit": item.unit,
                "group": groups.find(item.unit),
            },
            ensure_ascii=False,
        )
        + "\n"
        for item in items
    )
    here = Path(__file__).resolve().parent
    names = (
        "types_v1",
        "types_v1_values",
        "train_v1",
        "train_v1_values",
        "eval_v1",
        "eval_v1_values",
        "generate",
    )
    manifest = {
        "version": "types-v1",
        "generator_sha256": {
            f"{name}.py": v0.sha256((here / f"{name}.py").read_bytes().replace(b"\r\n", b"\n")) for name in names
        },
        "target_app": v0.JUICE_SHOP_IMAGE,
        "label_rule": "값을 쓸 때 정한다. 기준은 eval/label-guide.md 2-1절(v2)",
        "total": len(items),
        "requests": dict(sorted(Counter(f"{item.split} {item.label}" for item in items).items())),
        "categories": dict(sorted(Counter(f"{item.label} {item.category}" for item in items).items())),
        "index": {"file": "requests.jsonl", "sha256": v0.sha256(index.encode())},
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "requests.jsonl").write_text(index, encoding="utf-8", newline="\n")
    text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    (OUT / "manifest.json").write_text(text, encoding="utf-8", newline="\n")


def main() -> None:
    items = build_items()
    if not items:
        raise SystemExit("types_v1_values.py에 값이 아직 없다. 세트를 만들지 않았다.")
    if found := problems(items):
        raise SystemExit("\n".join(["세트를 만들지 않았다.", *found]))
    write(items)
    counts = Counter(f"{item.split} {item.label}" for item in items)
    print(f"새 유형 요청 {len(items)}건({dict(sorted(counts.items()))}). 보내지 않았다.")


if __name__ == "__main__":
    main()
