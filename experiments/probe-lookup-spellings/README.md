# 다르게 쓴 조회 요청을 앱이 얼마나 알아듣나

대량 조회 탐지는 앱이 같은 조회로 받는 요청을 모두 세야 한다. 하나라도 놓치면 그 모양으로 써서 세기를 피할 수 있다([조회 값 뽑기](../../docs/design/lookup-incident.md#4-조회-값은-요청을-묶을-때-한-번-뽑고-세는-일은-따로-한다)). 피하는 모양을 사람이 떠올리는 것으로는 부족해서, 무작위로 만든 요청을 실제 Juice Shop(v20.5.0)에 보내 대조했다. 2026-12-28에 로컬 kind에서 했다.

**15,000건을 보내 앱이 알아듣고 답한 1,552건(겹치지 않는 것 1,374가지)을 지금 코드가 모두 센다.**

## 방법

1. [`spellings.js`](spellings.js)가 `GET /rest/user/security-question?email=`의 주소와 쿼리 이름을 무작위로 고쳐 쓴다. 대괄호, 인코딩, 풀 수 없는 글자, 역슬래시, 이어진 `/`, 통째로 쓴 주소를 섞는다. 이메일은 언제나 가입된 것 하나다.
2. 앱이 보안 질문을 돌려준 요청만 [`answered.txt`](results/answered.txt)에 남긴다. 씨앗마다 보낸 수와 답한 수는 [`sent.jsonl`](results/sent.jsonl)에 있다.
3. [`LookupValuesTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/detection/LookupValuesTest.java)가 그 파일을 읽어, 하나라도 조회로 세지 않으면 실패한다.

## 찾은 것

씨앗 2에서 놓친 요청이 하나 나왔다. `GET x://rest/user/security-question?…`처럼 호스트 자리에 `rest`를 쓴 주소다. Juice Shop은 이어진 `/`를 하나로 합친 뒤 주소를 읽어서 `rest`도 경로로 본다. `http://rest/user/…`도 같다. 고친 뒤에 보낸 씨앗 3에서는 놓친 것이 없었다.

## 확인하지 못한 것

- 앱에 바로 보냈다. 앞에 있는 WAF나 로드 밸런서가 막거나 고쳐 쓰는 모양이 있을 수 있다.
- 무작위로 만든 것이라 모든 모양을 다 본 것은 아니다.
- 다른 앱은 다르게 알아들을 수 있다. 볼 API를 더하면 그 앱으로 다시 보낸다.

## 다시 돌리기

Juice Shop 컨테이너 안에서 돌린다. 앱에 바로 보내므로 WAF 로그에는 남지 않는다. 씨앗 하나에 1분쯤 걸린다.

```sh
kubectl --context kind-defenseloop -n lab exec -i deploy/juice-shop -- /nodejs/bin/node - 1 5000 < experiments/probe-lookup-spellings/spellings.js
```
