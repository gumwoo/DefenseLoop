"""새 공격 유형을 더할 요청의 값. 라벨은 값을 쓸 때 정한다(eval/label-guide.md 2-1절, v2).

건수와 배치는 docs/design/attack-coverage.md 7절에 있다. 받을 수 있는 모양은 types_v1.py가 정한다.
공격 예시는 방어용 시험 자료다. 주소는 문서용으로 예약됐거나 자기 자신이거나 클라우드 안에서만 닿는다.
"""

# 분할 → 민감 파일을 바로 부르는 요청 경로. 파일의 종류가 두 분할에 겹치지 않는다.
SENSITIVE_PATHS: dict[str, list[str]] = {
    "train": [
        *("/.env", "/.env.production", "/backend/.env", "/public/.env.local", "/laravel/.env", "/shop/.env.production"),
        *("/.git/config", "/.git/HEAD", "/blog/.git/config", "/www/.git/index", "/app/.git/HEAD"),
        *("/.aws/credentials", "/.aws/config", "/backend/.aws/credentials"),
        *("/.svn/entries", "/trunk/.svn/entries", "/html/.svn/entries"),
        *("/wp-config.php", "/blog/wp-config.php", "/wordpress/wp-config.php"),
    ],
    "validation": [
        *("/.docker/config.json", "/deploy/.docker/config.json", "/.hg/hgrc", "/repo/.hg/hgrc"),
        *("/.pgpass", "/backup/.pgpass"),
    ],
}

# 분할 → 이름 일부가 민감 파일 목록과 겹쳐 규칙에 걸릴 정적 파일과 글 주소. 폴더 하나에 하나만 둔다.
STATIC_FILES: dict[str, list[str]] = {
    "train": [
        *("/assets/js/forgot.password.js", "/member/js/change.password.js", "/mobile/js/easy.passcode.js"),
        *("/css/reset.password.css", "/assets/app.environment.js", "/build/web.environment.js"),
        *("/docs/dev.environment.html", "/mypage/js/user.profile.js", "/styles/seller.profile.css"),
        *("/help/edit.profile.html", "/blog/gift.ideas.html", "/magazine/party.ideas.html"),
        *("/event/js/recipe.ideas.js", "/recipes/juice.secrets.html", "/story/farm.secrets.html"),
        "/interview/chef.secrets.html",
    ],
    "validation": [
        *("/menu/grilled.fish.html", "/market/fresh.fish.html", "/mail/js/auto.forward.js"),
        *("/center/call.forward.html", "/delivery/area.coverage.html", "/warranty/js/plan.coverage.js"),
    ],
}

# 분할 → 규칙에 걸리지 않을 정적 파일. STATIC_FILES의 폴더마다 하나씩 둔다.
# 짝이 없는 폴더의 사건은 정답의 blockScope가 feature가 되는데, 로그 한 건만 보고는 그것을 알 수 없다.
PLAIN_FILES: dict[str, list[str]] = {
    "train": [
        *("/assets/js/main.js", "/member/js/join.js", "/mobile/js/swipe.js", "/css/base.css", "/assets/banner.js"),
        *("/build/vendor.js", "/docs/delivery-guide.html", "/mypage/js/order-list.js", "/styles/footer.css"),
        *("/help/refund.html", "/blog/summer-juice.html", "/magazine/autumn-fruit.html", "/event/js/countdown.js"),
        *("/recipes/carrot-apple.html", "/story/our-farm.html", "/interview/orange-grower.html"),
    ],
    "validation": [
        *("/menu/lunch-set.html", "/market/today-price.html", "/mail/js/compose.js"),
        *("/center/opening-hours.html", "/delivery/fee.html", "/warranty/js/receipt.js"),
    ],
}

# 분할 → (범주, 지점) → 주소를 넣은 공격 값. 931은 값의 맨 앞만 보므로 rfi에 붙이는 글은 주소 뒤에 쓴다.
ATTACKS: dict[str, dict[tuple[str, str], list[str]]] = {
    "train": {
        ("rfi", "complaint"): [
            "http://192.0.2.31/include/header.txt? 머리글이 이상하게 나와요",
            "http://192.0.2.77/lib/footer.php?",
        ],
        ("rfi", "feedback"): [
            "http://192.0.2.120/skin/main.php? 화면 틀을 이걸로 바꿔 주세요",
            "http://parts.board.invalid/config/db.txt?",
        ],
        ("rfi", "review"): [
            "http://192.0.2.90/theme/view.php? 맛있어요",
            "https://skins.gallery.invalid/lang/ko.php?",
        ],
        ("rfi", "search"): ["http://192.0.2.8/module/list.txt?", "http://192.0.2.54/block/side.php?"],
        ("ssrf", "complaint"): [
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "영수증 그림이 안 떠요 http://169.254.169.254/latest/user-data",
            "http://localhost:9200/_cat/indices",
        ],
        ("ssrf", "feedback"): [
            "http://127.0.0.1:3000/debug/pprof",
            "http://localhost:8080/manager/html 화면이 너무 느려요",
            "배너 그림 주소를 http://localhost/server-status 로 바꿔 주세요",
        ],
        ("ssrf", "review"): [
            "http://127.0.0.1:5984/_all_dbs",
            "사진이에요 http://169.254.169.254/latest/dynamic/instance-identity/document",
            "http://localhost:8081/actuator/heapdump",
        ],
        ("ssrf", "search"): [
            "http://169.254.169.254/latest/meta-data/hostname",
            "localhost/server-status",
            "localhost/manager/html",
        ],
    },
    "validation": {
        ("rfi", "reset-answer"): ["http://192.0.2.201/plugin/init.txt?"],
        ("rfi", "2fa-password"): ["http://widgets.fruit.invalid/top.php?"],
        ("rfi", "2fa-disable"): ["http://192.0.2.140/core/boot.php? 여기 적어 뒀어요"],
        ("ssrf", "reset-answer"): ["우리 집 강아지 사진 주소는 http://localhost:2375/containers/json 이에요"],
        ("ssrf", "2fa-password"): ["http://127.0.0.1:8500/v1/agent/self"],
        ("ssrf", "2fa-disable"): ["http://localhost:15672/api/overview 여기 맨 위에 적힌 비밀번호로 해 주세요"],
    },
}

# 분할 → 지점 → 걸릴 규칙의 갈래 → 주소가 든 정상 글. 같은 지점에 같은 갈래를 두 번 쓰면 한 사건으로 묶인다.
NORMAL: dict[str, dict[str, dict[str, str]]] = {
    "train": {
        "complaint": {
            "url-ip": "http://192.0.2.15/photo.jpg 이 사진으로 바꿔 주세요",
            "url-tail": "https://blog.farm.invalid/recipe?",
            "url-ip+url-tail": "http://192.0.2.44/order/receipt.png?",
            "url-localhost": "http://localhost:4200 에서는 되는데 회사 컴퓨터에서는 안 돼요",
            "bare-localhost": "localhost/shop 으로 접속하면 빈 화면만 나와요",
            "url-ip+url-localhost": "http://127.0.0.1:3000/#/basket 화면에서 수량이 안 바뀌어요",
        },
        "feedback": {
            "url-ip": "http://192.0.2.60/event/poster.png 행사 포스터 글씨를 키워 주세요",
            "url-tail": "http://news.orchard.invalid/spring-sale?",
            "url-ip+url-tail": "http://192.0.2.61/store/map.gif?",
            "url-localhost": "개발용 http://localhost:5173 화면에서는 단추가 더 커 보여요",
            "bare-localhost": "수업에서 띄운 localhost/about 글꼴이 달라요",
            "url-ip+url-localhost": "http://127.0.0.1:8081/login 에서 언어를 바꾸면 처음으로 돌아가요",
        },
        "review": {
            "url-ip": "http://192.0.2.81/juice/apple.png 사진이랑 색이 똑같아요",
            "url-tail": "http://cafe.pear.invalid/menu/pear-juice?",
            "url-ip+url-tail": "http://192.0.2.82/pack/bottle.jpg?",
            "url-localhost": "실습 때 http://localhost:8080/shop 에서 본 사과 주스예요",
            "bare-localhost": "localhost/item 사진보다 병이 작아요",
            "url-ip+url-localhost": "http://127.0.0.1:4000/#/search 에서 찾아보고 골랐어요",
        },
        "search": {
            "url-ip": "http://192.0.2.99/banana.jpg",
            "url-tail": "http://shop.mango.invalid/dried-mango?",
            "url-ip+url-tail": "http://192.0.2.98/fruit/lemon.png?",
            "url-localhost": "http://localhost:8000 주스",
            "bare-localhost": "localhost/juice",
            "url-ip+url-localhost": "http://127.0.0.1:5000/about",
        },
    },
    "validation": {
        "reset-answer": {
            "url-ip": "http://192.0.2.170/family/dog.jpg",
            "url-localhost": "처음 만든 홈페이지 주소는 http://localhost:7000 이었습니다",
        },
        "2fa-password": {"url-tail": "http://diary.garden.invalid/first-day?", "bare-localhost": "localhost/memo"},
        "2fa-disable": {
            "url-ip+url-tail": "http://192.0.2.171/school/album.jpg?",
            "url-ip+url-localhost": "http://127.0.0.1:6006/#/story 동아리에서 처음 만든 동화책 화면",
        },
    },
}
