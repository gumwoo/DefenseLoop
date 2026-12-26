#!/usr/bin/env bash
# just local-roles로 띄운 역할별 Pod 점검: Pod의 서비스 계정과 DB 계정, 드나들 수 있는 곳, DB 계정이 거절하는 일, 토큰, 실행 사용자.
# just local-shop까지 돌렸으면 네트워크 정책 실행기도 본다. 바꾸는 요청은 모두 저장하지 않는 것(dry-run)이나 거절될 것이다.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Windows의 Git Bash가 /dev/tcp 같은 인자를 Windows 경로로 바꾸지 않게 한다

k() { kubectl --context "kind-${KIND_CLUSTER:-defenseloop}" -n defenseloop "$@"; }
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

# 정책이 막은 곳은 답이 없어 시간이 지난다. Pod가 없거나 상대가 꺼져 있어 바로 실패한 것을 막힌 것으로 세지 않는다.
result() {
  case "$1" in
    0) echo open ;;
    124 | 143) echo blocked ;; # timeout의 종료 코드. 143은 BusyBox다
    *) echo "error-$1" ;;
  esac
}
# TCP로 이어지는지만 본다. API 서버는 TLS라 HTTP로 부르면 다른 까닭으로 실패한다.
connect() {
  local code=0
  k exec "deploy/$1" -c app -- timeout 3 bash -c "</dev/tcp/$2/$3" >/dev/null 2>&1 || code=$?
  result "$code"
}
agent_connect() {
  local code=0
  k exec deploy/agent -- python -c '
import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)
except TimeoutError:
    sys.exit(124)' "$1" "$2" >/dev/null 2>&1 || code=$?
  result "$code"
}
# 공격받는 쪽(lab)의 Pod. 나가는 정책이 없어서, 여기서 막히면 받는 쪽의 정책이 막은 것이다.
coraza_connect() {
  local code=0
  k -n lab exec deploy/coraza -c coraza -- timeout 3 nc -z -w 10 "$1" "$2" >/dev/null 2>&1 || code=$?
  result "$code"
}
sql() { k exec postgres-0 -- psql -U defenseloop -d defenseloop -tAc "$1"; }

roles='control-plane control-plane no no
log-collector waf-log-reader no yes
waf-executor waf-executor yes yes
agent agent no no'
shop=$(k get deployment network-policy-executor -o name --ignore-not-found) # 읽지 못하면 여기서 멈춘다
if [ -n "$shop" ]; then
  roles+=$'\nnetwork-policy-executor network-policy-executor no no'
else
  echo "건너뜀  네트워크 정책 실행기(just local-shop을 돌리지 않았다)"
fi

# 앱은 DB 연결을 쥐고 있어, Pod의 주소로 들어온 연결의 계정을 DB에서 본다.
while read -r app account policy logs; do
  check "$app: 서비스 계정" "$account" "$(k get pod -l "app=$app" -o jsonpath='{.items[0].spec.serviceAccountName}')"
  can() { k auth can-i "$@" --as="system:serviceaccount:defenseloop:$account" 2>/dev/null </dev/null || true; }
  check "$app: WAF 정책 고치기" "$policy" "$(can patch configmap/coraza-policy -n lab)"
  check "$app: Pod 로그 읽기" "$logs" "$(can get pods --subresource=log -n lab)"
  check "$app: Secret 읽기" no "$(can get secrets)"
  [ "$app" != agent ] || continue
  # 다시 띄운 직후에는 끝나는 중인 옛 Pod도 나온다.
  ip=$(k get pod -l "app=$app" -o go-template='{{range .items}}{{if not .metadata.deletionTimestamp}}{{.status.podIP}}{{"\n"}}{{end}}{{end}}' | head -n 1)
  check "$app: DB 계정" "defenseloop_${app//-/_}" \
    "$(sql "SELECT string_agg(DISTINCT usename, ',') FROM pg_stat_activity WHERE client_addr = '$ip'")"
done <<<"$roles"
# 에이전트는 물을 때만 연결한다.
check "agent: DB 계정" defenseloop_agent "$(k exec deploy/agent -- python -c \
  'import os, psycopg; print(psycopg.connect(os.environ["DATABASE_URL"]).execute("SELECT session_user").fetchone()[0])')"

host=host.docker.internal
api=kubernetes.default.svc
# 정책이 맞아도 모델 서버가 꺼져 있으면 에이전트의 점검이 실패한다. 먼저 이 PC에서 켜져 있는지 본다.
for port in 11434 11435; do
  curl -sf --max-time 3 "http://127.0.0.1:$port/api/version" >/dev/null || echo "주의: 이 PC의 $port에 Ollama가 없다. 아래 에이전트의 $port 점검은 실패한다."
done
# 이 PC가 인터넷에 못 나가면 아래의 "인터넷 blocked"는 뜻이 없다. 막지 않은 Pod에서 먼저 나가 본다.
check "Coraza → 인터넷(견줄 것)" open "$(coraza_connect 1.1.1.1 443)"
check "Coraza → 에이전트" blocked "$(coraza_connect agent.defenseloop 8091)"
check "Coraza → control-plane" blocked "$(coraza_connect control-plane.defenseloop 8080)"
check "Coraza → PostgreSQL" blocked "$(coraza_connect postgres.defenseloop 5432)"
policies=$(k get networkpolicy -o name) # 읽지 못하면 여기서 멈춘다. 없는 것으로 세지 않는다.
check "같은 네임스페이스를 모두 열던 옛 정책이 있음" no "$(grep -q same-namespace <<<"$policies" && echo yes || echo no)"
check "에이전트 → 임베딩 서버" open "$(agent_connect $host 11434)"
check "에이전트 → 모델 서버" open "$(agent_connect $host 11435)"
check "에이전트 → 인터넷" blocked "$(agent_connect 1.1.1.1 443)"
check "에이전트 → API 서버" blocked "$(agent_connect $api 443)"
check "에이전트 → Coraza" blocked "$(agent_connect coraza.lab 8080)"
check "에이전트 → control-plane" blocked "$(agent_connect control-plane 8080)"
check "control-plane → 에이전트" open "$(connect control-plane agent 8091)"
check "control-plane → 인터넷" blocked "$(connect control-plane 1.1.1.1 443)"
check "control-plane → 모델 서버" blocked "$(connect control-plane $host 11435)"
check "control-plane → API 서버" blocked "$(connect control-plane $api 443)"
check "control-plane → Coraza" blocked "$(connect control-plane coraza.lab 8080)"
check "로그 수집기 → 인터넷" blocked "$(connect log-collector 1.1.1.1 443)"
check "로그 수집기 → API 서버" open "$(connect log-collector $api 443)"
check "로그 수집기 → Coraza" blocked "$(connect log-collector coraza.lab 8080)"
check "로그 수집기 → 에이전트" blocked "$(connect log-collector agent 8091)"
check "로그 수집기 → 모델 서버" blocked "$(connect log-collector $host 11435)"
check "WAF 실행기 → Coraza" open "$(connect waf-executor coraza.lab 8080)"
check "WAF 실행기 → API 서버" open "$(connect waf-executor $api 443)"
check "WAF 실행기 → 인터넷" blocked "$(connect waf-executor 1.1.1.1 443)"
check "WAF 실행기 → 에이전트" blocked "$(connect waf-executor agent 8091)"
check "WAF 실행기 → 모델 서버" blocked "$(connect waf-executor $host 11435)"

if [ -n "$shop" ]; then
  # 설정은 뜰 때만 읽는다. 다시 띄우지 않았으면 통신은 열려 있어도 시험하지 않는다.
  check "로그 수집기: 통신을 시험하는 자산" asset-shop "$(k exec deploy/log-collector -- printenv DEFENSELOOP_CONNECTIVITY_ASSETID 2>/dev/null || true)"
  check "로그 수집기 → 프로브의 제어 포트" open "$(connect log-collector web.shop 9090)"
  check "로그 수집기 → ledger의 서비스 포트" blocked "$(connect log-collector ledger.shop 5432)"
  check "control-plane → 프로브의 제어 포트" blocked "$(connect control-plane web.shop 9090)"
  check "WAF 실행기 → 프로브의 제어 포트" blocked "$(connect waf-executor web.shop 9090)"
  check "Coraza → 프로브의 제어 포트" blocked "$(coraza_connect web.shop 9090)"
  check "네트워크 정책 실행기 → 프로브의 제어 포트" open "$(connect network-policy-executor web.shop 9090)"
  check "네트워크 정책 실행기 → API 서버" open "$(connect network-policy-executor $api 443)"
  check "네트워크 정책 실행기 → ledger의 서비스 포트" blocked "$(connect network-policy-executor ledger.shop 5432)"
  check "네트워크 정책 실행기 → Coraza" blocked "$(connect network-policy-executor coraza.lab 8080)"
  check "네트워크 정책 실행기 → 인터넷" blocked "$(connect network-policy-executor 1.1.1.1 443)"
  check "네트워크 정책 실행기 → 에이전트" blocked "$(connect network-policy-executor agent 8091)"
  check "네트워크 정책 실행기 → 모델 서버" blocked "$(connect network-policy-executor $host 11435)"

  can_policy() { k auth can-i "$2" "networkpolicies.networking.k8s.io${3:+/$3}" -n "${4:-shop}" --as="system:serviceaccount:defenseloop:$1" 2>/dev/null || true; }
  for policy in orders-ingress ledger-ingress; do
    check "네트워크 정책 실행기: $policy 고치기" yes "$(can_policy network-policy-executor patch $policy)"
  done
  check "네트워크 정책 실행기: 다른 정책(probe-control) 고치기" no "$(can_policy network-policy-executor patch probe-control)"
  check "네트워크 정책 실행기: 다른 네임스페이스의 정책 고치기" no "$(can_policy network-policy-executor patch postgres-from-clients defenseloop)"
  check "네트워크 정책 실행기: 정책 목록 보기" no "$(can_policy network-policy-executor list)"
  check "네트워크 정책 실행기: 정책 만들기" no "$(can_policy network-policy-executor create)"
  check "네트워크 정책 실행기: ledger-ingress 지우기" no "$(can_policy network-policy-executor delete ledger-ingress)"
  check "WAF 실행기: ledger-ingress 고치기" no "$(can_policy waf-executor patch ledger-ingress)"
  check "로그 수집기: ledger-ingress 고치기" no "$(can_policy waf-log-reader patch ledger-ingress)"

  # 권한이 있어도 내용이 다르면 승인 정책이 거절한다. 승인 정책이 켜져 있는지는 거절을 받아 봐야 안다. 저장하지 않는다.
  try_ingress() {
    local out
    out=$(k -n shop patch networkpolicy ledger-ingress --as=system:serviceaccount:defenseloop:network-policy-executor \
      --dry-run=server --type=merge -p "{\"spec\":{\"ingress\":[$1]}}" 2>&1) && echo accepted && return
    grep -q "ValidatingAdmissionPolicy 'defenseloop-network-policy-executor'" <<<"$out" && echo denied || echo "$out"
  }
  port='"ports":[{"protocol":"TCP","port":5432}]'
  check "승인 정책: 허용한 출발지만 남기기" accepted "$(try_ingress "{\"from\":[{\"podSelector\":{\"matchLabels\":{\"network-role\":\"orders\"}}}],$port}")"
  check "승인 정책: 출발지가 없는 규칙(모두 허용)" denied "$(try_ingress "{$port}")"
  check "승인 정책: 네임스페이스 밖의 주소" denied "$(try_ingress "{\"from\":[{\"ipBlock\":{\"cidr\":\"0.0.0.0/0\"}}],$port}")"
fi

# postgres Pod 안에서는 비밀번호 없이 계정을 바꿔 붙을 수 있다. 권한이 없으면 42501이다.
denied() {
  local out
  out=$(k exec postgres-0 -- psql -U "defenseloop_$1" -d defenseloop -v VERBOSITY=sqlstate -c "$2" 2>&1 || true)
  grep -o 42501 <<<"$out" || echo "${out:-답 없음}"
}
for account in control_plane log_collector waf_executor agent knowledge_indexer; do
  check "DB $account: 감사 로그 지우기" 42501 "$(denied $account 'DELETE FROM audit_log')"
done
check "DB agent: 사건 읽기" 42501 "$(denied agent 'SELECT 1 FROM incident')"
check "DB log_collector: 작업 넣기" 42501 "$(denied log_collector 'INSERT INTO job DEFAULT VALUES')"
check "DB control_plane: 변경 기록 넣기" 42501 "$(denied control_plane 'INSERT INTO policy_revision DEFAULT VALUES')"
if [ -n "$shop" ]; then
  check "DB network_policy_executor: 감사 로그 지우기" 42501 "$(denied network_policy_executor 'DELETE FROM audit_log')"
  check "DB network_policy_executor: WAF 로그 읽기" 42501 "$(denied network_policy_executor 'SELECT 1 FROM waf_event')"
  # 실행기끼리는 작업을 행으로 나눴다. 들어가더라도 되돌린다.
  check "DB network_policy_executor: WAF의 작업 넣기" 42501 \
    "$(denied network_policy_executor "BEGIN; INSERT INTO job (kind) VALUES ('APPLY'); ROLLBACK")"
fi

for app in control-plane agent; do
  token=$(k exec "deploy/$app" -- sh -c 'test -e /var/run/secrets/kubernetes.io/serviceaccount/token && echo yes || echo no' 2>/dev/null || true)
  check "$app: Kubernetes 토큰이 있음" no "$token"
done
for app in $(cut -d ' ' -f 1 <<<"$roles"); do
  check "$app: 실행 사용자" 10001 "$(k exec "deploy/$app" -- id -u 2>/dev/null || true)"
done

[ "$failures" -eq 0 ] || { echo "실패 $failures건"; exit 1; }
