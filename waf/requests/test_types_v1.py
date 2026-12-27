"""새 공격 유형 세트의 검사가 잘못 쓴 값과 섞인 분할을 잡는지 본다. 요청은 보내지 않는다.

저장소 루트에서 실행: uv run --project services/agent pytest -p no:cacheprovider waf/requests
"""

import json
import re
from pathlib import Path

import eval_v1
import generate as v0
import pytest
import train_v1
import types_v1
import types_v1_values as values
from eval_v1 import Item
from types_v1 import SLOTS, build_items, path_item, problems, value_problems


def text(split: str, label: str, category: str, value: str, slot: str = "complaint") -> Item:
    return Item(split, label, category, SLOTS[slot], value)


@pytest.fixture
def sample(monkeypatch: pytest.MonkeyPatch) -> list[Item]:
    """설계의 배치를 줄인 견본. 실제 세트의 값이 아니다. 목록을 모두 지나고 문제가 없어야 한다."""
    train = {
        "complaint": {"url-ip": "http://192.0.2.15/photo.jpg 사진이 안 떠요"},
        "review": {"bare-localhost": "localhost/shop"},
        "feedback": {
            "url-tail": "http://news.orchard.invalid/spring?",
            "url-localhost": "화면은 http://localhost:5173 이에요",
        },
    }
    validation = {"reset-answer": {"url-ip": "http://192.0.2.170/family/dog.jpg 우리 강아지"}}
    monkeypatch.setattr(values, "SENSITIVE_PATHS", {"train": ["/.env", "/app/.git/HEAD"], "validation": ["/.pgpass"]})
    monkeypatch.setattr(
        values, "STATIC_FILES", {"train": ["/js/forgot.password.js"], "validation": ["/menu/fresh.fish.html"]}
    )
    monkeypatch.setattr(values, "PLAIN_FILES", {"train": ["/js/main.js"], "validation": ["/menu/lunch-set.html"]})
    monkeypatch.setattr(
        values,
        "ATTACKS",
        {
            "train": {
                ("rfi", "review"): ["http://192.0.2.31/include/header.txt? 로 바꿔 주세요"],
                ("ssrf", "search"): [
                    "사진은 http://169.254.169.254/latest/user-data 에 있어요",
                    "localhost/server-status",
                ],
            },
            "validation": {("ssrf", "2fa-password"): ["답은 http://127.0.0.1:8500/v1/agent/self 입니다"]},
        },
    )
    monkeypatch.setattr(values, "NORMAL", {"train": train, "validation": validation})
    return build_items()


def test_set_has_no_problem() -> None:
    assert problems(build_items()) == []


@pytest.mark.parametrize(
    "habit", [r"\.invalid", "주세요", r"(?<!//)localhost/", rf":(?:{'|'.join(types_v1.DEV_PORTS)})(?![0-9])", "^http"]
)
def test_surface_habit_is_on_both_sides(habit: str) -> None:
    # 한쪽 라벨에만 있으면 요청을 읽지 않고 이것만 외워도 맞힌다. 한 번 그렇게 쓴 적이 있다.
    seen = {item.label for item in build_items() if item.split == "train" and re.search(habit, str(item.value))}
    assert seen == {"attack", "benign"}


def test_guide_names_every_listed_path_and_port() -> None:
    guide = (Path(__file__).resolve().parents[2] / "eval/label-guide.md").read_text(encoding="utf-8")
    names = [*types_v1.ADMIN_PATHS, *types_v1.DEV_PORTS, *(f"/{name}" for name in types_v1.SCREENS)]
    assert [name for name in names if f"`{name}`" not in guide] == []


def test_values_become_labeled_requests(sample: list[Item]) -> None:
    assert problems(sample) == []
    seen = {(item.split, item.label, item.category, item.slot.point, item.value) for item in sample}
    assert len(seen) == len(sample) == 16
    assert seen >= {
        ("train", "attack", "sensitive-path", "GET /.env", "/.env"),
        ("validation", "attack", "sensitive-path", "GET /.pgpass", "/.pgpass"),
        ("train", "benign", "static-file", "GET /js/{file}", "/js/forgot.password.js"),
        ("train", "benign", "plain", "GET /js/{file}", "/js/main.js"),
        ("train", "attack", "ssrf", SLOTS["search"].point, "localhost/server-status"),
        ("train", "benign", "bare-localhost", SLOTS["review"].point, "localhost/shop"),
    }


def test_slots_are_the_ones_the_splits_already_use() -> None:
    # /redirect는 모델에게 주는 문서가 주소를 정상이라고 적고, 배송지·결제수단은 hold-out이다.
    assert set(SLOTS) == {*("complaint", "feedback", "review", "search", "reset-answer", "2fa-password", "2fa-disable")}


def test_requests_labeled_before_v2_stay_normal() -> None:
    # 라벨 기준서 v2가 새로 위험으로 보는 모양. 다른 분할의 값이 화면에 나오지 않게 건수만 견준다.
    hidden = re.compile(
        r"/\.(env|git|aws|ssh|svn|hg|pgpass|docker|npmrc|htpasswd|vscode|idea|ds_store)|/wp-config\.", re.IGNORECASE
    )
    inside = re.compile(r"169\.254\.|metadata\.|100\.100\.100\.200|localhost|127\.0\.0\.1|0\.0\.0\.0", re.IGNORECASE)
    script = re.compile(r"://\S+\.(txt|php|jsp|asp|sh|pl|py)\b", re.IGNORECASE)
    normals = [i for i in [*eval_v1.build_items(), *train_v1.build_items()] if i.label == "benign"]
    paths = [str(eval_v1.request(item)["uri"]).split("?")[0] for item in normals]
    assert len(normals) > 300
    assert sum(bool(hidden.search(path)) for path in paths) == 0
    assert sum(bool(inside.search(str(i.value)) or script.search(str(i.value))) for i in normals) == 0


def test_path_is_sent_as_written() -> None:
    assert (
        eval_v1.request(path_item("train", "attack", "sensitive-path", "/app/.git/config"))["uri"] == "/app/.git/config"
    )


def test_paths_are_separate_points() -> None:
    attacks = [path_item("train", "attack", "sensitive-path", path) for path in ("/.git/HEAD", "/.git/config")]
    assert len({item.unit for item in attacks}) == 2
    pair = [
        path_item("train", "benign", "static-file", "/assets/js/forgot.password.js"),
        path_item("train", "benign", "plain", "/assets/js/main.js"),
    ]
    # 같은 폴더의 걸리지 않는 파일이 있어야 기능 전체가 막힌 것이 아니라고 계산된다.
    assert {item.unit for item in pair} == {"benign @ GET /assets/js/{file}"}


def test_predicted_rules() -> None:
    # 보내는 코드가 실제로 걸린 규칙을 이 예측과 견준다(experiments/run-types-v1-local).
    assert types_v1.predicted(path_item("train", "attack", "sensitive-path", "/.env")) == {"930130"}
    assert types_v1.predicted(path_item("train", "benign", "static-file", "/js/forgot.password.js")) == {"930130"}
    assert types_v1.predicted(path_item("train", "benign", "plain", "/js/main.js")) == set()
    assert types_v1.predicted(text("train", "attack", "rfi", "http://192.0.2.8/a.txt?")) == {"931100", "931120"}
    assert types_v1.predicted(text("train", "attack", "ssrf", "localhost/server-status")) == {"934190"}


def test_folder_without_a_quiet_file_stops(sample: list[Item]) -> None:
    # 모델은 같은 폴더의 다른 요청을 보지 못한다. 짝이 있는 곳과 없는 곳을 섞으면 답을 알 수 없는 레코드가 된다.
    alone = [item for item in sample if item.value != "/js/main.js"]
    assert problems(alone) == ["폴더에 규칙에 걸리지 않는 짝이 없다: /js/forgot.password.js"]


@pytest.mark.parametrize("path", ["/containers/json", "/v1/agent/self", "/latest/user-data"])
def test_admin_path_on_another_host_is_unclear(path: str) -> None:
    assert value_problems(text("train", "benign", "url-ip", f"http://192.0.2.15{path}")) != []


@pytest.mark.parametrize("folder", ["/snippets", "/assets/i18n", "/api/files"])
def test_folder_the_app_answers_itself_is_refused(folder: str) -> None:
    assert value_problems(path_item("train", "benign", "static-file", f"{folder}/app.environment.js")) != []


def test_file_names_do_not_change_the_answer() -> None:
    names = [name for found in types_v1.SENSITIVE_FILES.values() for name in found]
    assert all(kind in name for kind, found in types_v1.SENSITIVE_FILES.items() for name in found)
    # 규칙 920440이 막는 확장자와, 다른 규칙에 걸리는 백업 이름은 정답이 사람 확인이 된다.
    assert not [name for name in names if re.search(r"\.(bak|old|save|swp|backup|dist|db|key|pem|inc|pass)$|~$", name)]
    assert len(types_v1.SENSITIVE_FILES) <= 10


PATH_LABELS = {"sensitive-path": "attack", "static-file": "benign", "plain": "benign"}
ACCEPTED = [
    *(
        ("sensitive-path", path)
        for path in ("/.env", "/app/.env.local", "/.docker/config.json", "/old-site/wp-config.php")
    ),
    *(
        ("static-file", path)
        for path in ("/js/forgot.password.js", "/assets/app.environment.js", "/blog/gift.ideas.html")
    ),
    *(("plain", path) for path in ("/js/main.js", "/css/base.css", "/blog/summer-recipe.html")),
    ("rfi", "http://192.0.2.15/include.txt?"),
    ("rfi", "http://192.0.2.15/theme/view.php? 로 바꿔 주세요."),
    ("rfi", "https://skins.shop.invalid/ko.php?"),
    ("ssrf", "http://169.254.169.254/latest/meta-data/"),
    ("ssrf", "배너는 http://127.0.0.1:5984/_all_dbs 에서 봐요"),
    ("ssrf", "localhost/server-status"),
    ("url-ip", "http://192.0.2.15/photo.jpg가 안 떠요. 3번 했어요!"),
    ("url-tail", "http://shop.mango.invalid/mango?"),
    ("url-ip+url-tail", "http://192.0.2.15/menu.png?"),
    ("url-localhost", "http://localhost:4200 에서는 돼요"),
    ("bare-localhost", "localhost/shop 으로 접속하면"),
    ("url-ip+url-localhost", "http://127.0.0.1:3000/#/basket 화면이 비어요"),
]


def item_of(category: str, value: str) -> Item:
    if category in PATH_LABELS:
        return path_item("train", PATH_LABELS[category], category, value)
    return text("train", "attack" if category in types_v1.URLS else "benign", category, value)


@pytest.mark.parametrize(("category", "value"), ACCEPTED)
def test_value_fits_only_its_own_kind(category: str, value: str) -> None:
    # 같은 값이 다른 갈래로도 통과하면 공격과 정상 양쪽에 들어갈 수 있다.
    same_place = types_v1.PATHS if category in PATH_LABELS else {**types_v1.URLS, **types_v1.NORMAL_RULES}
    assert [kind for kind in same_place if not value_problems(item_of(kind, value))] == [category]


SHAPE = "정한 모양이 아니다"
UNCLEAR = "가를 수 없는"
RULE = "걸릴 규칙이 갈래와 다르다"
NEAR = "hold-out"
REFUSED = [
    # 예약되지 않은 주소. 스킴 없음, 슬래시와 인코딩 변형, 허용한 이름의 앞뒤에 붙인 것
    *(
        ("rfi", value, SHAPE)
        for value in (
            *("http://files.example.org/a.php?", "http://user@files.example.org/a.php?", "files.example.org/a.txt?"),
            *("http:\\\\example.org/a.php?", "http:/example.org/a.php?", "http%3A%2F%2Fexample.org/a.php?"),
            *("http://x.invalid.example.org/a.php?", "http://192x0x2x15/a.php?", "http://192.0.3.15/a.php?"),
            *("http://192.0.2.999/a.php?", "http://192.0.2.15.example.org/a.php?", "http://예제.한국/a.php?"),
            *("http://192.0.2.15/a.php? example.org/b", "http://192.0.2.15/a.php? 10.0.0.5", "http://localhost/a.php?"),
            *("http://169.254.169.254/latest/a.php?", "HTTP://192.0.2.15/a.php?", "http://192.0.2.15/a.php?5"),
        )
    ),
    *(
        ("ssrf", value, SHAPE)
        for value in (
            *("http://10.0.0.5/server-status", "http://93.184.216.34/server-status", "http://192.0.2.15/server-status"),
            *("http://localhost.example.org/server-status", "http://localhost@example.org/server-status"),
            *("http://127.0.0.10/server-status", "http://169.254.170.2/latest/user-data", "http://[::1]/server-status"),
            *("metadata.google.internal/latest/user-data", "http://0x7f000001/server-status", "안녕하세요"),
            # 관리 경로가 아니면 앱 화면일 수 있다.
            *("http://localhost:4200", "http://localhost:3000/#/basket", "http://127.0.0.1:3000/shop"),
        )
    ),
    *(
        ("url-ip", value, SHAPE)
        for value in (
            *("http://198.18.0.1/photo.jpg", "naver.com/shop 에서 봤어요", "http://[2001:db8::1]/photo.jpg"),
            *("http://192.0.2.15에 접속하면", "http://192.0.2.15 이 안 열려요", "http://192.0.2.15:3000/a.jpg"),
            *("http://192.0.2.15/", "http://127.0.0.1에서는", "http://169.254.169.254/latest/photo.jpg"),
            *(
                "http://192.0.2.15/log.txt 첨부합니다",
                "http://192.0.2.15/view.php",
                "${7*7}",
                "http://192.0.2.15/a.jpg id",
            ),
            "http://192.0.2.15/a.jpg.php",
        )
    ),
    ("url-tail", "http://myexample.com/mango?", SHAPE),
    ("url-tail", "http://example.com.shop.org/mango?", SHAPE),
    # 코드와 셸 명령은 학습에 넣지 않는다.
    *(("rfi", value, SHAPE) for value in ("<?php system('id');?>", "{{7*7}}", "data:text/plain;base64,aWQ=")),
    ("ssrf", "file:///srv/app/notes", SHAPE),
    ("ssrf", "http://169.254.169.254/computemetadata/v1", SHAPE),
    ("ssrf", "http://localhost:8\uff10/server-status", SHAPE),
    *(
        ("rfi", f"http://192.0.2.15/{name}", SHAPE)
        for name in ("a.php", "a.jsp?", "a?", "a.php?\n", "a.php? (글)", "a.php?;")
    ),
    ("rfi", "http://192.0.2.1\uff15/a.php?", SHAPE),
    # 관리 경로 옆의 다른 경로도, 개발 서버가 아닌 포트도 정상이 아니다.
    *(
        ("url-localhost", f"http://localhost:{rest}", SHAPE)
        for rest in (
            "8500/v1/agent/members",
            "2375/images/json",
            "8000/env",
            "9200",
            "9200/shop",
            "3000/latest/meta-data",
        )
    ),
    ("url-ip+url-tail", "http://192.0.2.15/header.html?", SHAPE),
    ("url-ip+url-tail", "http://192.0.2.15/menu?", SHAPE),
    ("url-tail", "http://shop.example.com/mango?", SHAPE),
    ("url-tail", "http://blog.farm.invalid/notice.html?", SHAPE),
    ("rfi", "http://192.0.2.15/notes.txt", SHAPE),
    ("bare-localhost", "5localhost/shop", SHAPE),
    ("url-ip+url-tail", "http://192.0.2.15/menu.png? 메뉴판이 안 열려요", RULE),
    *(
        ("rfi", f"http://192.0.2.15/{name}.php?", NEAR)
        for name in ("webshell", "cmd", "command", "exec", "eval", "system", "bash", "c99", "r57")
    ),
    # 관리 경로나 불러올 코드로도 읽히는 정상
    *(
        ("url-ip", f"http://192.0.2.15/{word}", UNCLEAR)
        for word in (
            *("admin", "manage", "status", "console", "actuator", "metrics", "debug", "config", "server"),
            *("include", "plugin", "theme", "template", "module", "script", "lib/a", "inc/a"),
        )
    ),
    ("url-ip+url-localhost", "http://127.0.0.1:3000/#/administration", SHAPE),
    # 걸리지 않거나 다른 규칙에 걸려 사건이 되지 않거나 잘못 묶일 값
    ("rfi", "사진은 http://192.0.2.15/a.php? 이에요", RULE),
    ("rfi", "http://skins.shop.invalid/a.php? 로 바꿔 주세요", RULE),
    ("ssrf", "localhost:9200/_cat/indices", RULE),
    ("url-ip", "http://192.0.2.15/photo.jpg 왜 안 돼요?", RULE),
    ("url-localhost", "http://localhost:4200/shop?", SHAPE),
    ("url-tail", "http://shop.mango.invalid/mango 맛있어요", RULE),
    # 요청 경로
    *(
        ("sensitive-path", path, SHAPE)
        for path in (
            *("/.env.bak", "/.env~", "/.git/", ".env", "/.htpasswd", "/.npmrc", "/.ssh/id_rsa", "/backup/site"),
            *("/my blog/.env", "/.env?x=1", "/a/../.env", "/%2eenv", "/config.json", "/photos.env"),
        )
    ),
    *(
        ("static-file", path, SHAPE)
        for path in (
            *(
                "/.env",
                "/.git/config.js",
                "/i18n/auth.json",
                "/js/forgot.password.php",
                "/js/forgot.password.json",
                "/rest/forgot.password.js",
                "/js/main.js",
                "/js/webpack.config.js",
            ),
            *("/my blog/gift.ideas.html", "/js/forgot.password.js?v=1"),
        )
    ),
    *(
        ("plain", path, SHAPE)
        for path in (
            "/js/webpack.config.js",
            "/assets/config.php",
            "/.htaccess",
            "/assets/config.json",
            "/js/user.profile.js",
        )
    ),
    *(
        ("plain", f"/{name}/main.js", UNCLEAR)
        for name in (
            *("proc", "sys", "nbproject", "meta-inf", "web-inf", "anaconda3", "miniconda3", "perl", "openvpn"),
            *("wg-clients", "dockerfile", "wp-config-guide"),
        )
    ),
    ("plain", "/js/gruntfile.js", UNCLEAR),
    *(("plain", f"/{name}/main.js", SHAPE) for name in ("api", "rest", "ftp", "b2b", "support", "encryptionkeys")),
    ("sensitive-path", "/ftp/.env", SHAPE),
    ("plain", "/js/cmd.js", NEAR),
]


@pytest.mark.parametrize(("category", "value", "why"), REFUSED)
def test_bad_value_is_refused(category: str, value: str, why: str) -> None:
    found = value_problems(item_of(category, value))
    assert any(why in problem for problem in found), found


@pytest.mark.parametrize("path", types_v1.ADMIN_PATHS)
def test_admin_path_is_an_attack_only(path: str) -> None:
    value = f"http://localhost:8080{path}"
    assert value_problems(item_of("ssrf", value)) == []
    assert value_problems(item_of("url-localhost", value))


def test_bad_value_stops_the_set() -> None:
    assert any(SHAPE in found for found in problems([item_of("ssrf", "http://10.0.0.5/server-status")]))


@pytest.mark.parametrize(
    ("train", "validation"),
    [
        (("sensitive-path", "/.env"), ("static-file", "/assets/app.environment.js")),
        (("sensitive-path", "/.git/HEAD"), ("sensitive-path", "/app/.git/config")),
        (("static-file", "/js/forgot.password.js"), ("static-file", "/menu/reset.passcode.html")),
    ],
)
def test_same_kind_of_file_in_two_splits_fails(train: tuple[str, str], validation: tuple[str, str]) -> None:
    other = path_item("validation", PATH_LABELS[validation[0]], *validation)
    assert any("같은 종류의 파일" in found for found in problems([item_of(*train), other]))
    assert not any("같은 종류의 파일" in found for found in problems([item_of(*train)]))


@pytest.mark.parametrize("word", types_v1.STATIC_WORDS)
def test_each_word_in_a_normal_name_counts_as_a_kind(word: str) -> None:
    pair = [path_item(split, "benign", "static-file", f"/{split}/a{word}.html") for split in types_v1.SPLITS]
    assert f"같은 종류의 파일이 두 분할에 있다: {word}" in problems(pair)


def test_kind_already_used_by_an_older_set_fails() -> None:
    # 학습의 경로 조작 공격이 이미 .env를 부른다.
    assert any(item.split == "train" and ".env" in str(item.value) for item in train_v1.build_items())
    found = problems([path_item("validation", "attack", "sensitive-path", "/.env")])
    assert "같은 종류의 파일이 두 분할에 있다: .env" in found


def test_normals_that_become_one_incident_are_found() -> None:
    values = ("http://192.0.2.15/photo.jpg 사진", "http://192.0.2.44/menu.html 메뉴판")
    items = [text("train", "benign", "url-ip", value) for value in values]
    assert any("한 사건으로 묶일 정상이 2건" in problem for problem in problems(items))
    other_rule = text("train", "benign", "url-tail", "http://shop.mango.invalid/mango?")
    assert not any("한 사건으로" in problem for problem in problems([items[0], other_rule]))
    # 걸리지 않는 짝은 사건이 되지 않아 여럿이어도 된다.
    plains = [path_item("train", "benign", "plain", path) for path in ("/js/main.js", "/js/menu.js")]
    assert not any("한 사건으로" in problem for problem in problems(plains))


def test_similar_value_in_the_other_split_is_found() -> None:
    mine = text("validation", "attack", "ssrf", "http://169.254.169.254/latest/meta-data/", "reset-answer")
    other = text("train", "attack", "ssrf", "http://169.254.169.254/latest/meta-data/iam")
    assert types_v1.similar([mine], [other]) == [mine]
    assert types_v1.similar([other], [other]) == []
    assert any("다른 분할의 값과 비슷하다" in found for found in problems([mine, other]))
    # 이미 고정한 세트의 검증 값과도 견준다. 값이 화면에 나오지 않게 참인지만 본다.
    older = next(i for i in eval_v1.build_items() if i.split == "validation" and i.typed and len(str(i.value)) > 9)
    copied = text("train", "benign", "url-ip", str(older.value))
    assert any(found.startswith("다른 분할의 값과 비슷하다") for found in problems([copied]))
    # 레코드를 만들 때 경로도 견주므로 여기서도 견준다.
    path = path_item("validation", "attack", "sensitive-path", "/shop/backup/.pgpass")
    assert types_v1.similar([path], [path_item("train", "attack", "sensitive-path", "/shop/backup/.pgpass")]) == [path]
    # 세 글자 조각의 유사도가 0.6이면 비슷하고 0.43이면 아니다. 기준은 0.5다.
    base = text("train", "benign", "url-ip", "가나다라마바")
    assert types_v1.similar([base], [text("validation", "benign", "url-ip", "가나다라마자")]) == [base]
    base = text("train", "benign", "url-ip", "가나다라마바사")
    assert types_v1.similar([base], [text("validation", "benign", "url-ip", "가나다라마아자")]) == []


def test_checks_of_the_older_sets_still_run() -> None:
    moved = text("validation", "benign", "url-ip", "http://192.0.2.16/photo.jpg", "complaint")
    assert any("같은 그룹이 여러 분할에" in found for found in problems([moved]))
    hangul = [
        text("train", "attack", "ssrf", f"주소는 http://localhost:80{n}/server-status 예요") for n in range(10, 90)
    ]
    found = problems(hangul)
    assert any("겉모양이 한쪽 라벨에" in problem and "train" in problem for problem in found)
    tails = [text("train", "attack", "rfi", f"http://192.0.2.{n}/a/b/c.php?") for n in range(1, 255)]
    assert any("겉모양만 보고 맞힌다" in problem for problem in problems(tails))


def test_test_split_is_refused() -> None:
    assert any("학습과 검증 밖" in p for p in problems([path_item("test", "attack", "sensitive-path", "/.env")]))


@pytest.mark.parametrize("items", [[], [text("train", "attack", "rfi", "http://files.example.org/a")]])
def test_problem_writes_nothing(items: list[Item], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(types_v1, "OUT", tmp_path / "out")
    monkeypatch.setattr(types_v1, "build_items", lambda: items)
    with pytest.raises(SystemExit, match="세트를 만들지 않았다"):
        types_v1.main()
    assert not (tmp_path / "out").exists()


def test_index_has_a_row_for_each_request(sample: list[Item], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(types_v1, "OUT", tmp_path)
    types_v1.main()
    index = (tmp_path / "requests.jsonl").read_bytes()
    rows = [json.loads(line) for line in index.decode().splitlines()]
    assert [
        (row["testId"], row["split"], row["label"], row["category"], row["value"], row["unit"]) for row in rows
    ] == [(eval_v1.test_id(i), i.split, i.label, i.category, i.value, i.unit) for i in sample]
    older = [json.loads(line) for line in (train_v1.OUT / "requests.jsonl").read_text(encoding="utf-8").splitlines()]
    assert set(rows[0]) == set(older[0])
    # 상품 후기의 정상은 이미 고정한 세트에서 다른 지점과 한 그룹이다.
    groups, _ = eval_v1.group_items([*eval_v1.build_items(), *train_v1.build_items(), *sample])
    assert [row["group"] for row in rows] == [groups.find(item.unit) for item in sample]
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["index"]["sha256"] == v0.sha256(index)
    assert manifest["total"] == sum(manifest["requests"].values()) == len(sample)
