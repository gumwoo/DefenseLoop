#!/usr/bin/env bash
# 로컬 kind 환경 점검: NetworkPolicy 허용 1건과 차단 4건, Coraza 규칙 기록과 정책 반영, WAF 실행기 권한 2건, WAF 로그 읽기 권한 4건, pgvector.
set -euo pipefail

ctx="kind-defenseloop"
curl_image="curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c"
k() { kubectl --context "$ctx" "$@"; }
failures=0

check() {
  local name="$1" expected="$2" actual="$3"
  if [ "$actual" = "$expected" ]; then
    echo "PASS  $name (기대 $expected, 실제 $actual)"
  else
    echo "FAIL  $name (기대 $expected, 실제 $actual)"
    failures=$((failures + 1))
  fi
}

# lab 밖의 Pod 하나를 띄워 두고 exec로 요청한다(kubectl run --rm -i는 짧은 출력을 놓칠 때가 있다).
# 응답 코드를 찍고, 연결이 안 되면 curl 종료 코드를 찍는다. 둘째 인자는 더 보낼 헤더다(없어도 된다).
probe() {
  k exec -n netpol-test probe -- sh -c \
    "code=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H '${2:-Accept: */*}' '$1') && echo \$code || echo curl-exit-\$?"
}

# Juice Shop Pod에서 TCP 연결을 시도한다. 이미지에 셸이 없어 node로 하고, DNS도 막혀 있어 IP로 부른다.
# MSYS_NO_PATHCONV: Git Bash가 /nodejs/...를 Windows 경로로 바꾸지 않게 한다.
juice_shop_connect() {
  MSYS_NO_PATHCONV=1 k exec -n lab deploy/juice-shop -- /nodejs/bin/node -e '
    const [host, port] = process.argv.slice(1);
    const done = (result) => { console.log(result); process.exit(); };
    require("node:net")
      .connect({ host, port, timeout: 5000 })
      .on("connect", () => done("connected"))
      .on("timeout", () => done("timeout"))
      .on("error", (e) => done(e.code));
  ' "$1" "$2"
}

k create namespace netpol-test --dry-run=client -o yaml | k apply -f - >/dev/null
k delete pod -n netpol-test probe --ignore-not-found >/dev/null
k run probe -n netpol-test --image="$curl_image" --restart=Never --command -- sleep 600 >/dev/null
trap 'k delete pod -n netpol-test probe --ignore-not-found --wait=false >/dev/null' EXIT
k wait -n netpol-test --for=condition=Ready pod/probe --timeout=120s >/dev/null

check "허용: 다른 네임스페이스 → Coraza" 200 "$(probe http://coraza.lab:8080/)"
check "차단: 다른 네임스페이스 → Juice Shop 직접" curl-exit-28 "$(probe http://juice-shop.lab:3000/)"
# 연결되면 PostgreSQL이 HTTP 요청을 거절하고 끊어서 curl-exit-52가 나온다.
check "차단: 다른 네임스페이스 → PostgreSQL" curl-exit-28 "$(probe http://postgres.defenseloop:5432/)"
# Coraza는 어디서 온 연결이든 받는다. 여기서 막히면 Juice Shop의 Egress 정책이 막은 것이다.
coraza_ip=$(k get service -n lab coraza -o jsonpath='{.spec.clusterIP}')
check "차단: Juice Shop → 밖(Coraza)" timeout "$(juice_shop_connect "$coraza_ip" 8080)"
# API 서버는 같은 노드에 있다. 자기 노드로 가는 통신은 문서상 정책의 예외라, CNI가 막는지 따로 본다.
api_ip=$(k get service -n default kubernetes -o jsonpath='{.spec.clusterIP}')
check "차단: Juice Shop → API 서버" timeout "$(juice_shop_connect "$api_ip" 443)"

# 처음에는 모든 규칙이 관측이라 SQL 인젝션 요청도 통과한다. 막혔는지가 아니라 규칙 942100이 감사 로그에 남는지 본다.
mark="local-check-$(date +%s)"
probe "http://coraza.lab:8080/rest/products/search?q=%27%20OR%201%3D1--&mark=$mark" >/dev/null
sleep 2
rule=$(k logs -n lab deploy/coraza --since=2m | grep '"transaction"' | grep -F "$mark" | grep -oF '[id \"942100\"]' | head -n 1 || true)
check "Coraza: SQL 인젝션 요청을 규칙 942100으로 기록" '[id \"942100\"]' "$rule"
# WAF가 ConfigMap에 있는 정책으로 검사하면 그 파일의 해시를 보낸 요청에 418을 준다(docs/design/waf-adapter.md).
policy_sha=$(k get configmap -n lab coraza-policy -o jsonpath='{.data.defenseloop\.conf}' | sha256sum | cut -d ' ' -f 1)
check "Coraza: ConfigMap의 정책이 반영됨" 418 "$(probe http://coraza.lab:8080/ "X-DefenseLoop-Policy-Sha256: $policy_sha")"

# can-i는 권한이 없으면 no를 찍고 종료 코드 1로 끝난다.
account_can() {
  local account="$1"
  shift
  k auth can-i "$@" -n lab --as="system:serviceaccount:defenseloop:$account" 2>/dev/null || true
}
check "WAF 실행기: 정책 ConfigMap 수정" yes "$(account_can waf-executor patch configmap/coraza-policy)"
check "WAF 실행기: 다른 ConfigMap 수정" no "$(account_can waf-executor patch configmap/coraza-run)"
check "WAF 로그 읽기: Pod 목록" yes "$(account_can waf-log-reader list pods)"
check "WAF 로그 읽기: Pod 로그" yes "$(account_can waf-log-reader get pods --subresource=log)"
check "WAF 로그 읽기: 정책 ConfigMap 수정" no "$(account_can waf-log-reader patch configmap/coraza-policy)"
check "WAF 로그 읽기: Pod 안에서 명령 실행" no "$(account_can waf-log-reader create pods --subresource=exec)"

pgvector=$(k exec -n defenseloop postgres-0 -- psql -U defenseloop -d defenseloop -tAc \
  "CREATE EXTENSION IF NOT EXISTS vector; SELECT extversion FROM pg_extension WHERE extname = 'vector';" | tail -n 1)
check "PostgreSQL: pgvector 확장" 0.8.6 "$pgvector"

[ "$failures" -eq 0 ] || { echo "실패 $failures건"; exit 1; }
