#!/usr/bin/env bash
# kind에서 정책 ConfigMap을 바꾸면 Coraza Pod까지 반영되는지 본다. 규칙 942100 하나를 차단으로 올렸다가 처음 상태로 되돌린다.
# 정책은 WAF 실행기 계정(waf-executor)의 권한으로 바꾼다. --dry-run을 붙이면 API 서버가 검사만 하고 저장하지 않는다.
# just local-up을 돌린 뒤 저장소 루트에서 실행한다: bash experiments/probe-coraza-policy-reload/kind-roundtrip.sh
set -euo pipefail

port=18099
file=defenseloop.conf
rule='SecRuleUpdateActionById 942100 \"deny,status:403\"\n' # JSON 문자열 안에 넣는 모양
sqli='/rest/products/search?q=%27%20OR%201%3D1--'
normal='/rest/products/search?q=apple'
dry=() && [ "${1:-}" != --dry-run ] || dry=(--dry-run=server)
failures=0 changed=no pf=

k() { kubectl --context kind-defenseloop -n lab "$@"; }
patch() { k patch configmap coraza-policy --as=system:serviceaccount:defenseloop:waf-executor --type=merge "${dry[@]}" -p "$1" 2>&1; }
version() { k get configmap coraza-policy -o jsonpath='{.metadata.resourceVersion}'; }
policy() { k get configmap coraza-policy -o jsonpath='{.data}'; }
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: juice-shop.lab' "${@:2}" "http://127.0.0.1:$port$1" || true; }
check() {
  if [ "$2" = "$3" ]; then echo "PASS  $1 ($3)"; else echo "FAIL  $1 (기대 $2, 실제 $3)"; failures=$((failures + 1)); fi
}
# WAF가 이 해시의 정책으로 검사할 때까지(최대 3분) 표지 요청을 보낸다.
wait_policy() {
  local start=$SECONDS code=
  while [ $((SECONDS - start)) -lt 180 ]; do
    code=$(status / -H "X-DefenseLoop-Policy-Sha256: $2")
    [ "$code" != 418 ] || break
    sleep 1
  done
  check "$1" 418 "$code"
  echo "      걸린 시간 약 $((SECONDS - start))초"
}
cleanup() {
  if [ "$changed" = yes ]; then
    echo "중간에 멈춰 정책을 처음 상태로 되돌린다."
    k patch configmap coraza-policy --type=merge -p "{\"data\":{\"$file\":null}}" || echo "되돌리지 못했다. coraza-policy를 확인한다."
  fi
  [ -z "$pf" ] || kill "$pf" 2>/dev/null || true
}

[ -z "$(policy)" ] || { echo "정책이 비어 있지 않아 멈춘다. 이 스크립트는 처음 상태에서만 돈다."; exit 1; }
trap cleanup EXIT
# 함수(k)로 띄우면 kill이 kubectl까지 가지 않는다.
kubectl --context kind-defenseloop -n lab port-forward service/coraza "$port:8080" >/dev/null 2>&1 &
pf=$!
for _ in $(seq 20); do [ "$(status "$normal")" = 000 ] || break; sleep 0.5; done

empty_sha=$(printf '' | sha256sum | cut -d ' ' -f 1)
rule_sha=$(printf "SecRuleUpdateActionById 942100 \"deny,status:403\"\n" | sha256sum | cut -d ' ' -f 1)
check "처음: 빈 정책이 켜져 있음" 418 "$(status / -H "X-DefenseLoop-Policy-Sha256: $empty_sha")"
sqli_before=$(status "$sqli")
check "처음: 정상 검색" 200 "$(status "$normal")"
check "처음: SQL 인젝션 요청이 막히지 않음" yes "$([ "$sqli_before" != 403 ] && [ "$sqli_before" != 000 ] && echo yes || echo "$sqli_before")"

old=$(version)
[ "${#dry[@]}" -gt 0 ] || changed=yes
out=$(patch "{\"metadata\":{\"resourceVersion\":\"$old\"},\"data\":{\"$file\":\"$rule\"}}") && r=yes || r=no
check "실행기 권한으로 정책 쓰기" yes "$r"
echo "      $out"
if [ "${#dry[@]}" -gt 0 ]; then
  out=$(patch "{\"metadata\":{\"resourceVersion\":\"1\"},\"data\":{\"$file\":\"$rule\"}}") && r=yes || r=no
  check "낡은 버전으로 쓰면 거절" no "$r"
  echo "      $out"
  out=$(patch "{\"metadata\":{\"resourceVersion\":\"$old\"},\"data\":{\"$file\":null}}") && r=yes || r=no
  check "규칙 파일 지우기" yes "$r"
  echo "      $out"
  check "dry-run 뒤에도 정책이 비어 있음" "" "$(policy)"
  exit "$failures"
fi
[ "$r" = yes ] || { changed=no; exit 1; }

wait_policy "바꾼 정책이 Pod까지 반영됨" "$rule_sha"
check "차단: SQL 인젝션 요청" 403 "$(status "$sqli")"
check "차단: 정상 검색은 그대로" 200 "$(status "$normal")"
patch "{\"metadata\":{\"resourceVersion\":\"$old\"},\"data\":{\"$file\":null}}" >/dev/null && r=yes || r=no
check "낡은 버전으로 쓰면 거절" no "$r"

patch "{\"metadata\":{\"resourceVersion\":\"$(version)\"},\"data\":{\"$file\":null}}" >/dev/null && r=yes || r=no
check "되돌리기(규칙 파일 지우기)" yes "$r"
[ "$r" != yes ] || changed=no
wait_policy "되돌린 정책이 Pod까지 반영됨" "$empty_sha"
check "되돌린 뒤: SQL 인젝션 요청이 처음과 같음" "$sqli_before" "$(status "$sqli")"
check "되돌린 뒤: 정책이 비어 있음" "" "$(policy)"
k get pods -l app=coraza
[ "$failures" -eq 0 ] && echo "모두 통과" || { echo "실패 $failures건"; exit 1; }
