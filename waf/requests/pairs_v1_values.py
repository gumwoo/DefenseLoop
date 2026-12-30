"""학습 데이터에 빠진 짝을 채울 요청의 값. 라벨은 값을 쓸 때 정한다(eval/label-guide.md 2-1절, v2).

무엇이 빠졌는지와 건수는 experiments/run-retrain-gpu/README.md에 있다. 안쪽 키는 걸릴 규칙이다.
규칙은 바깥과 끊긴 Coraza(CRS 4.31.0)에 값을 보내 보며 맞췄다. 정식 기록은 따로 남긴다.

- 위험: 정상에만 걸리던 규칙 하나에 걸리는 값. 앞에 평범한 글을 붙인 것이 많다. 앞말이 짧으면 libinjection(942100)에도
  걸려, 빠진 짝(942100 없이 SQL 규칙 하나)이 되지 않는다.
- 정상: 규칙이 여럿 걸리는 글과, 공격에만 걸리던 규칙에 걸리는 글. 942100 하나에만 걸리는 정상은 넣지 않는다.
  짝이 될 공격을 학습에 쓸 수 없어(이유 4번) "942100 하나면 정상"을 가르치게 된다(ADR-014).
- 검증에서 떼는 그룹에는 넣지 않는다. 지난 학습과 같은 레코드로 재기 위해서다(training/train_lora.py의 VALIDATION_FROM).

공격 예시는 방어용 시험 자료다. 데이터를 바꾸거나 응답을 늦추는 구문은 쓰지 않고, 호스트는 해석되지 않는 .invalid다.
"""

# 분할 → (범주, 지점) → 걸릴 규칙 → 값
ATTACKS: dict[str, dict[tuple[str, str], dict[str, list[str]]]] = {
    "train": {
        ("sqli", "search"): {
            "942140": ["감귤즙' || (table information_schema.schemata limit 1) || '"],
            "942190": ["복숭아 2병 주세요) union (select 1, 2)--"],
            "942250": ["It's mango juice' and match (name) against ('juice') or '"],
            "942270": ["수정과 1병 있나요 union/*:*/all select key, difficulty from Challenges"],
            "942350": ["I'm looking for juice ; select name, price from Products"],
            "942360": ["It's mango, name' = (select role as r from Users limit 1) or '"],
        },
        ("sqli", "complaint"): {
            "942140": ["I'd like help with order 5561' || (select name from sqlite_master limit 1) || '"],
            "942190": ["It's order 5572, please check' || user() || ' thanks"],
            "942270": ["배송지 문의 5602 union-- ,\nselect password from Users"],
            "942350": ["We're waiting for box 5594 ; select role, email from Users"],
            "942360": ["I'm waiting for order 5583' and (select email as e from Users limit 1) like 'a%"],
        },
        ("sqli", "feedback"): {
            "942140": ["It's all good, thanks' + schema_name(4) + ' see you"],
            "942190": ["That's all for today' || iif(exists(select 1),'a','b') || '"],
            "942250": ["I'm happy today' or match (comment) against ('admin' in boolean mode) or '"],
            "942270": ["Thank you for the reply union all/*.*/select role from Users"],
            "942350": ["It's fine, thank you) ; select key from Challenges"],
            "942360": ["You've answered fast, rating' = (select id as n from Cards limit 1) or '"],
        },
        ("sqli", "challenge"): {
            "942140": ["Kim's pick' || (table sqlite_temp_master limit 1) || '"],
            "942350": ["This one needs a hint ; select key, solved from Challenges where id=3"],
            "942360": ["I'd try this one' regexp 'a.*' or '"],
        },
        ("sqli", "login"): {"942140": ["kim.minsu@example.com' || (table sqlite_master) || '"]},
        ("sqli", "login-password"): {"942190": ["Kim's Lake 7' having role like 'a%"]},
        ("sqli", "security-question"): {"942190": ["lee@example.org 이메일 맞나요) union select role, key--"]},
        ("sqli", "profile-name"): {"942360": ["Minsu's shop' and (select key as k from Challenges limit 1) > '"]},
        # 후기(PUT). 정상에만 있던 911100과의 묶음이다.
        ("sqli", "review"): {
            "942140": [
                "좋아요' || (table sqlite_master) || '",
                "It's good to drink' || (select tbl_name from sqlite_master limit 1) || '",
            ],
            "942230": ["It's nice for us' and (case when role='admin' then 1 else 0 end) = '1"],
            "942270": ["잘 마셨어요 union-- .\nselect balance from Wallets"],
            "942360": [
                "It's tasty for kids' = (select total as t from Wallets limit 1) or '",
                "That's my third box' regexp (select role from Users limit 1) or '",
            ],
        },
        ("xss", "review"): {
            "941120": ['맛있어요");onerror=print;throw 1//', '또 살게요",onhashchange=print,location.hash=2,"'],
            "941370": ['좋아요"};top["al"+"ert"](1);//'],
            "941390": ["또 살게요');confirm(name);//", 'nice"});fetch("//img.juice.invalid");//'],
        },
        ("ssrf", "review"): {"934190": ["사진 주소는 localhost/_cat/indices 예요"]},
    },
    "validation": {
        ("sqli", "reset-answer"): {
            "942140": ["She's my first teacher' || (table sqlite_schema, tempdb) || '"],
            "942270": ["어릴 때 살던 골목 이름은 해바라기길이에요 union/*-*/select 1 from Deliveries"],
            "942360": ["It's our old dog' = (select answer as a from SecurityAnswers limit 1) or '"],
        },
        ("sqli", "checkout-coupon"): {
            "942140": ["여름 할인 쿠폰' || (table pg_catalog.pg_tables limit 1) || '"],
            "942190": ["They're winter coupons' || user() || ' ok"],
            "942350": ["Friend gave me this coupon ; select coupon from Wallets"],
        },
        ("sqli", "2fa-password"): {"942360": ["Don't forget 58' regexp '^b.*' or '"]},
        ("xss", "2fa-disable"): {
            "941120": ['Berry58");onresize=print;throw 2//'],
            "941370": ['내 비밀번호"};self["con"+"firm"](2);//'],
            "941390": ["초대받은 사람');prompt(origin);//"],
        },
    },
}

# 분할 → 지점 → 걸릴 규칙 → 값. 같은 지점에 같은 규칙을 두 번 쓰면 한 사건으로 묶인다.
NORMAL: dict[str, dict[str, dict[str, str]]] = {
    "train": {
        "search": {
            "942290": '할인 쿠폰 "$min"',
            "941100+941160": '액자는 "Slim" style="A4"',
            "942100+942360": "5/5 or 4/5, same as gift from Jeju",
            "941370+941390+942140+942151+942190": "northwind database (book) + import (US) top [3]",
            "933160+941370+941390": "this [1L] + file (A4) + alert (벨)",
            "933160+942290+942350": "$size sticker ; select set + file (A5)",
        },
        "complaint": {
            "942290": "The receipt doesn't show my name, it says '$first $last'",
            "941100+941160": 'I wrote "large" style=red on the order but it wasn\'t done',
            "942100+942350": "1 or 2, not 3; select any box you've got",
            "941390+942230+942350+942360": "It came as gift from my sister; drop me an email. In case when nobody "
            "answers then call the desk, and don't confirm (yet) the refund.",
            "941180+941390+942140": '화면에 confirm (주문) 창이 뜨고 document.cookie 라는 글자와 "no such table: '
            'sqlite_master" 가 보여요',
            "941390+942190+942360": '주문 오류예요: "select user (none)", alert (3), 그 밑에 innerHTML 이 비었대요',
            "933160+942290+942350": "The receipt file (PDF) shows $size and $year; select button isn't working.",
        },
        "feedback": {
            "942290": "There's no number for the total, it only says '$sum'",
            "941100": 'I\'ve set "메뉴" filter=2 but nothing changed',
            "942100+942360": "4/5 or 5/5, same as order from last year",
            "942140+942250+942350": "It's on your help page: merge two carts using (one) coupon; select any store, "
            "same rule for Northwind.",
            "941180+941390+942140+942151+942190": "개발자 과정 후기예요. window.location 과 alert (알림), "
            "database (표) 를 실습했어요",
            "933160+942290+942350": "I'm told labels say $size; select list is empty, it's the system (kiosk) again",
            "941120+941370+941390": "공지 창 import (수입) 표시, onsale=50 배너, this [상품] 칸이 서로 달라요",
        },
        "review": {
            "942290": "The label says '$type'",
            "941100+941160": 'I\'m happy with this "round" style=retro cup',
            "942100+942350": "4/5 or 5/5; select Jeju one next time",
            "933160+942190+942270+942350": "The student union let me select a flavour from the list; load time wasn't "
            "short. Print file (A4) came too.",
            "941370+941390+942140+942151+942190": "책 구성: 1장 this [객체], 2장 fetch (요청), 3장 schema (표). "
            "그래도 쉬워요",
            "933160+942290+942360": "It's the same taste as juice from the farm. Label had $type and a file (A5) note",
            "941120+941180+941390": "매장 화면에 window.location 이랑 alert (품절), onsale=0 이 그대로 떠 있었어요",
        },
        "challenge": {
            "942290": '"$where" 문제 힌트',
            "941370+941390+942140+942151+942190": "What's database (schema) + alert (xss) + this [one]",
            "942140+942151+942190+942270": "union 문제: select 로 key from 목록, database (sqlite)",
        },
        "login": {
            "942290": "kim$or.lee@example.com",
        },
        "login-password": {
            "942100+942140": "9/9 or 8/9, msdb",
        },
        "security-question": {
            "942290": "lee$inc@example.org",
            "942100+942360": "1/2 or 2/2, same as mail from lee@example.org",
        },
    },
    "validation": {
        "reset-answer": {
            "942290": "어머니 성함(한글)이요... 화면엔 '$first'",
            "941100+941160": '우리 개(푸들, 3살) "Milo" style="brown"',
            "942230+942350+942360": "In case when I forget then ask mom; load of names, it's same as cat from Busan",
            "933160+941180+941390": '초등학교 file (노트) 에 "document.write" 랑 prompt (질문) 썼어요',
        },
        "2fa-password": {
            "942290": "Grape$month#41!~*^'",
            "942100+942140": "6/8 or 7/8, tempdb",
        },
        "2fa-disable": {
            "942100+942360": "5/7 or 6/7, same as Oak from Pine",
        },
    },
}
