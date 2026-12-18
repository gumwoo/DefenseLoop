#!/usr/bin/env bash
# 로컬 kind 환경 점검: NetworkPolicy 허용·차단 1쌍, Coraza 차단, pgvector.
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
# 응답 코드를 찍고, 연결이 안 되면 curl 종료 코드를 찍는다.
probe() {
  k exec -n netpol-test probe -- sh -c \
    "code=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 '$1') && echo \$code || echo curl-exit-\$?"
}

k create namespace netpol-test --dry-run=client -o yaml | k apply -f - >/dev/null
k delete pod -n netpol-test probe --ignore-not-found >/dev/null
k run probe -n netpol-test --image="$curl_image" --restart=Never --command -- sleep 600 >/dev/null
trap 'k delete pod -n netpol-test probe --ignore-not-found --wait=false >/dev/null' EXIT
k wait -n netpol-test --for=condition=Ready pod/probe --timeout=120s >/dev/null

check "허용: 다른 네임스페이스 → Coraza" 200 "$(probe http://coraza.lab:8080/)"
check "차단: 다른 네임스페이스 → Juice Shop 직접" curl-exit-28 "$(probe http://juice-shop.lab:3000/)"
check "Coraza: SQL 인젝션 요청 차단" 403 "$(probe "http://coraza.lab:8080/rest/products/search?q=%27%20OR%201%3D1--")"

pgvector=$(k exec -n defenseloop postgres-0 -- psql -U defenseloop -d defenseloop -tAc \
  "CREATE EXTENSION IF NOT EXISTS vector; SELECT extversion FROM pg_extension WHERE extname = 'vector';" | tail -n 1)
check "PostgreSQL: pgvector 확장" 0.8.6 "$pgvector"

[ "$failures" -eq 0 ] || { echo "실패 $failures건"; exit 1; }
