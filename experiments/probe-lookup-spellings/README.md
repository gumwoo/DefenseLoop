# 다르게 쓴 조회 요청을 앱이 얼마나 알아듣나

대량 조회 탐지는 앱이 조회로 받는 요청을 모두 세고, 다른 사람을 조회했으면 다른 값으로 세야 한다. 하나라도 어긋나면 그 모양으로 써서 세기를 피할 수 있다([조회 값 뽑기](../../docs/design/lookup-incident.md#4-조회-값은-요청을-묶을-때-한-번-뽑고-세는-일은-따로-한다)). 피하는 모양을 사람이 떠올리는 것으로는 부족해서, 무작위로 만든 요청을 실제 Juice Shop(v20.5.0)에 보내 대조했다. 2026-12-28에 로컬 kind에서 했다.

- **한 사람을 여러 모양으로 조회한 15,000건**: 앱이 알아듣고 답한 1,552건(겹치지 않는 것 1,374가지)을 지금 코드가 모두 조회로 센다.
- **세 사람의 이메일을 섞은 5,000건**: 앱이 답한 1,203건을 모두 세고, 서로 다른 사람을 조회한 요청을 같은 값으로 센 것이 없다.

## 방법

1. [`spellings.js`](spellings.js)가 `GET /rest/user/security-question?email=`의 주소와 쿼리 이름을 무작위로 고쳐 쓴다. 대괄호, 인코딩, 풀 수 없는 글자, 역슬래시, 이어진 `/`, 통째로 쓴 주소를 섞는다. 이메일은 언제나 가입된 것 하나다.
2. 앱이 보안 질문을 돌려준 요청만 [`answered.txt`](results/answered.txt)에 남긴다. 씨앗마다 보낸 수와 답한 수는 [`sent.jsonl`](results/sent.jsonl)에 있다.
3. `several`을 붙이면 요청마다 가입된 이메일 셋을 늘 같은 순서로 쓰고, 이름만 앱이 `email`로 읽는 것과 읽지 않는 것을 섞는다. 앱이 답한 질문 번호를 앞에 붙여 [`several.txt`](results/several.txt)에 남긴다. 번호는 사람마다 다르다.
4. [`LookupValuesTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/detection/LookupValuesTest.java)가 두 파일을 읽는다. 하나라도 조회로 세지 않거나, 다른 사람을 조회한 요청이 같은 값이면 실패한다.

## 찾은 것

씨앗 2에서 놓친 요청이 하나 나왔다. `GET x://rest/user/security-question?…`처럼 호스트 자리에 `rest`를 쓴 주소다. Juice Shop은 이어진 `/`를 하나로 합친 뒤 주소를 읽어서 `rest`도 경로로 본다. `http://rest/user/…`도 같다. 고친 뒤에 보낸 씨앗 3에서는 놓친 것이 없었다.

그 뒤의 독립 검증에서 둘이 더 나왔다. 앞의 시험은 이메일이 언제나 하나라, 조회로 세기만 하면 통과했다. 다른 사람인데 같은 값으로 세는 것은 볼 수 없었다.

- **진짜 이름의 자리만 옮긴 것.** `%65mail[]%ff`를 앱은 `email`로 읽지 않는데 우리는 읽었다. 이메일을 늘 같은 순서로 쓰고 진짜 `email`의 자리만 옮기면, 앱은 매번 다른 사람을 조회하고 우리는 값을 합쳐 한 가지로 셌다. 고치기 전 코드는 `several.txt` 1,203건 가운데 273건을 다른 사람의 조회와 같은 값으로 셌다.
- **호스트 자리에 역슬래시를 섞은 것.** `GET http:///\x/rest/user/...`를 앱은 `x`를 떼고 읽는다. 고치기 전 코드는 이런 요청 341건을 세지 않았다.

첫 번째는 Coraza를 거쳐도 통했다([기록](results/through-coraza.txt)). 세 요청이 각각 다른 사람의 질문을 받았는데 DB에는 한 가지 값으로 남았다. CRS는 규칙 920250으로 경고했고, 막지 않는 설정이라 통과했다. 고친 코드를 올리고 다시 보내니 이 셋을 세 가지로, 같은 방법으로 이메일 12개를 옮겨 가며 쓴 12건을 열두 가지로 셌다. 한 사람을 두 모양으로 조회한 것은 그대로 한 가지다. 두 번째는 Coraza를 거치면서 역슬래시가 `%5C`로 바뀌어 조회가 되지 않았다.

어떤 모양을 앱이 읽을지 맞히는 대신 다음처럼 바꿨다.

- 이름이 `email`인 인자가 여럿이면 이름까지 받은 글자 그대로 이어 값으로 쓴다. 하나라도 다르게 쓰면 다른 값이다.
- 통째로 쓴 주소나 역슬래시가 든 주소는 끝이 같으면 그 API로 본다.

## 확인하지 못한 것

- Coraza를 거쳐 보낸 것은 위의 기록에 있는 21건뿐이고, 나머지는 앱에 바로 보냈다. 앞에 있는 WAF나 로드 밸런서가 막거나 고쳐 쓰는 모양이 있을 수 있다. AWS WAF를 거쳐 보내지는 않았다.
- 무작위로 만든 것이라 모든 모양을 다 본 것은 아니다.
- 다른 앱은 다르게 알아들을 수 있다. 볼 API를 더하면 그 앱으로 다시 보낸다.

## 다시 돌리기

Juice Shop 컨테이너 안에서 돌린다. 앱에 바로 보내므로 WAF 로그에는 남지 않는다. 씨앗 하나에 1분쯤 걸린다.

```sh
kubectl --context kind-defenseloop -n lab exec -i deploy/juice-shop -- /nodejs/bin/node - 1 5000 < experiments/probe-lookup-spellings/spellings.js
kubectl --context kind-defenseloop -n lab exec -i deploy/juice-shop -- /nodejs/bin/node - 4 5000 several < experiments/probe-lookup-spellings/spellings.js
```
