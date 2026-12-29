# 다르게 쓴 토큰에서 앱과 같은 계정을 읽나

[계정 수를 세는 기능](../../docs/design/account-access-incident.md)은 토큰에 적힌 계정 번호를 읽는다. 앱은 읽는데 우리가 읽지 못하거나, 앱은 다른 계정으로 보는데 우리가 같은 계정으로 보면 그 모양으로 세기를 피할 수 있다. 그래서 무작위로 고쳐 쓴 토큰을 실제 Juice Shop(v20.5.0)에 보내 비교했다. 2026-12-29에 이 PC의 Docker에 앱만 따로 띄워 했다.

**10,000건 가운데 앱이 주소를 돌려준 1,551건에서 모두 계정 번호를 읽고, 다른 사람의 주소를 받은 토큰을 같은 계정으로 세지 않는다.**

처음 만든 코드는 이 가운데 299건을 읽지 못했다. Jackson 3.1.9가 짝이 없는 서로게이트가 든 이름(295건)과 해시가 같은 이름 수백 개(4건)를 거절하기 때문이다. Node는 둘 다 읽는다. 토큰에 `"\ud800":1`만 더하면 세기를 피할 수 있었으므로 [`AccountTokens`](../../services/control-plane/src/main/java/io/github/gumwoo/defenseloop/waflog/AccountTokens.java)에서 둘 다 읽게 고쳤다.

## 방법

1. [`tokens.js`](tokens.js)가 주소가 있는 계정 넷의 번호로 토큰을 만든다. 숫자를 문자열·소수·배열로 쓴 것, 이름을 `\u0064`처럼 바꾼 것, 같은 이름을 두 번 쓴 것, 아주 긴 숫자와 깊은 배열, 깨진 글자, 짝이 없는 서로게이트(`\ud800`)가 든 이름, Jackson의 해시가 같은 이름 400개, base64 끝에 남는 글자, `bearer`의 대소문자를 섞는다. 서명 없는 토큰을 받아 주는 이 앱의 취약점(Unsigned JWT)을 써서 서명 키 없이 만든다.
2. `GET /api/Addresss`에 보내고, 주소를 돌려준 것만 [`answered.txt`](results/answered.txt)에 남긴다. 줄 앞은 앱이 준 주소의 주인이다. 번호를 배열로 적어 둘의 주소를 받으면 `1+3`처럼 쓴다. 씨앗마다 보낸 수와 응답 코드는 [`sent.jsonl`](results/sent.jsonl)에 있다.
3. [`AccountTokensTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/waflog/AccountTokensTest.java)가 이 파일을 읽는다. 하나라도 읽지 못하거나, 주인이 다른데 해시가 같으면 실패한다.

## 헤더를 바꿔 Coraza를 거친 요청

토큰을 읽어도 로그가 틀리면 세지 못한다. [`coraza.py`](coraza.py)로 로컬 kind와 같은 설정의 Coraza(CRS 4.31.0 이미지)를 거쳐 Juice Shop에 7건을 보내고, 앱의 답과 Coraza가 남긴 줄을 [`coraza.jsonl`](results/coraza.jsonl)에 적었다.

| 요청                                    | 앱의 답                       | Coraza가 남긴 응답 코드 |
| --------------------------------------- | ----------------------------- | ----------------------- |
| 토큰만                                  | 200, 계정 1의 주소            | 200                     |
| 없는 계정 번호                          | 200, 빈 목록                  | 200                     |
| 토큰이 아닌 값                          | 401                           | 401                     |
| `Expect: 100-continue`를 더함           | 100 다음에 200, 계정 1의 주소 | **100**                 |
| `Authorization`을 두 번(계정 1, 2)      | 200, 계정 1의 주소            | 200                     |
| Jackson의 해시가 같은 이름의 헤더 300개 | 200, 계정 1의 주소            | 200                     |
| 같은 헤더 400개                         | 200, 계정 1의 주소            | 200                     |

처음 만든 코드는 두 가지를 놓쳤다.

- 100을 앱이 거절한 것으로 보고 세지 않았다. 지금은 응답 코드를 모르는 것으로 보고 센다.
- 헤더가 400개인 줄은 Jackson이 거절해 통째로 버렸다. 계정뿐 아니라 규칙에 걸린 것도 보지 못한다. 이 기능보다 먼저 있던 문제다. 지금은 읽는다.

[`CorazaAuditLogParserTest`](../../services/control-plane/src/test/java/io/github/gumwoo/defenseloop/waflog/CorazaAuditLogParserTest.java)가 이 파일을 읽어 확인한다.

## 확인하지 못한 것

- 무작위 토큰은 앱에 바로 보냈다. WAF나 로드 밸런서가 막거나 고쳐 쓰는 모양이 있을 수 있다.
- AWS WAF는 거치지 않았다.
- 한 계정을 여러 모양으로 쓴 것은 여러 계정으로 센다. `7`, `"07"`, `[7]`은 앱에는 같은 사람이지만 우리에게는 다른 값이다. 덜 세지는 않으므로 그대로 둔다.
- 배열로 적어 한 번에 여러 계정을 여는 토큰은 한 계정으로 센다.
- 다른 앱은 다르게 읽을 수 있다. 볼 앱을 더하면 그 앱으로 다시 보낸다.

## 다시 돌리기

```sh
cd experiments/probe-account-tokens
export MSYS_NO_PATHCONV=1 # Windows의 Git Bash에서만 필요하다
docker network create token-probe
docker run -d --name token-shop --network token-probe --network-alias shop bkimminich/juice-shop:v20.5.0
docker run -d --name token-coraza --network token-probe -p 127.0.0.1:18092:8080 \
  -e BACKEND=shop:3000 -e PORT=8080 -e ANOMALY_INBOUND=1000000000 -e ANOMALY_OUTBOUND=1000000000 \
  -e CORAZA_AUDIT_ENGINE=On -e CORAZA_AUDIT_LOG_PARTS=ABFHZ -e CORAZA_REQ_BODY_LIMIT=131072 \
  ghcr.io/coreruleset/coraza-crs:4.31.0-caddy-alpine-202612180712

# Juice Shop이 뜬 뒤에
for seed in 1 2 3 4; do
  docker exec -i token-shop /nodejs/bin/node - $seed 2500 < tokens.js 2>> sent.new >> answered.new
done
python coraza.py token-coraza coraza.new

docker rm -f token-shop token-coraza && docker network rm token-probe
```
