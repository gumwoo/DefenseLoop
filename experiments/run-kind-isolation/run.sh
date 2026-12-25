#!/usr/bin/env bash
# 에이전트 Pod에서 나가 보며 네임스페이스 정책과 ClusterNetworkPolicy가 막는지 잰다. 설명은 README.md에 있다.
# kind를 바꾼다: 모두 여는 정책과 ClusterNetworkPolicy(CRD, DaemonSet)를 넣었다가 끝나면 지운다.
# 이 PC의 11434와 11435에서 무언가 듣고 있어야 한다. 저장소 루트에서 실행한다: bash experiments/run-kind-isolation/run.sh <결과 폴더>
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Windows의 Git Bash가 /dev/tcp 같은 인자를 Windows 경로로 바꾸지 않게 한다

here=experiments/run-kind-isolation
out=${1:?결과 폴더를 적는다}
mkdir -p "$out"
[ -z "$(ls -A "$out")" ] || { echo "$out이 비어 있지 않다. 앞 실행의 결과와 섞인다." >&2; exit 1; }
failures=0

k() { kubectl --context kind-defenseloop -n defenseloop "$@"; }

for port in 11434 11435; do
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || { echo "이 PC의 $port에서 듣는 것이 없다. 막힌 것과 가릴 수 없다." >&2; exit 1; }
done
host=$(docker exec defenseloop-control-plane getent ahostsv4 host.docker.internal | awk 'NR == 1 { print $1 }')
executor=$(k get pod -l app=waf-executor -o jsonpath='{.items[0].status.podIP}')
# 이름은 한 번만 푼다. 잴 때마다 풀면 DNS가 실패한 것과 연결이 막힌 것이 섞인다.
aws=$(k exec deploy/agent -- python -c 'import socket; print(socket.gethostbyname("wafv2.ap-northeast-2.amazonaws.com"))')
[ -n "$host" ] && [ -n "$executor" ] && [ -n "$aws" ] || { echo "주소를 알아내지 못했다: 이 PC '$host', 실행기 '$executor', AWS '$aws'" >&2; exit 1; }

# 연결만 열고 바로 닫는다. 아무것도 보내지 않는다. 시간 초과만 blocked다. 거절이나 다른 실패는 따로 적는다.
probe='
import json, socket, sys, time
from concurrent.futures import ThreadPoolExecutor

condition, *targets = sys.argv[1:]

def connect(target, turn):
    name, address = target.split("=")
    host, port = address.rsplit(":", 1)
    time.sleep(turn - 1)
    try:
        socket.create_connection((host, int(port)), 3).close()
        result = "open"
    except TimeoutError:
        result = "blocked"
    except OSError as error:
        result = f"error-{type(error).__name__}"
    return json.dumps({"condition": condition, "from": "agent", "to": name, "turn": turn, "result": result})

# 대상끼리는 서로 기다릴 까닭이 없어 함께 잰다. 같은 대상은 1초 간격으로 세 번 연다.
tries = [(target, turn) for target in targets for turn in (1, 2, 3)]
with ThreadPoolExecutor(len(tries)) as pool:
    print("\n".join(pool.map(connect, *zip(*tries))))
'
result() {
  case "$1" in
    0) echo open ;;
    124 | 143) echo blocked ;; # timeout의 종료 코드. 143은 BusyBox다
    *) echo "error-$1" ;;
  esac
}
# 막지 않은 쪽에서 같은 때에 나가 본다. 여기가 open이어야 에이전트의 blocked가 정책 때문이다.
reference() {
  local condition=$1 from=$2 to=$3 code=0
  shift 3
  "$@" >/dev/null 2>&1 || code=$?
  echo "{\"condition\": \"$condition\", \"from\": \"$from\", \"to\": \"$to\", \"turn\": 1, \"result\": \"$(result $code)\"}"
}
bash_connect() { k exec "deploy/$1" -c app -- timeout 3 bash -c "</dev/tcp/$2/$3"; }
# 노드에서 나가는 연결에는 Pod의 정책이 걸리지 않는다. 실행기의 주소가 살아 있는지 본다.
node_connect() { docker exec defenseloop-control-plane timeout 3 bash -c "</dev/tcp/$1/$2"; }
coraza_connect() { k -n lab exec deploy/coraza -c coraza -- timeout 3 nc -z -w 10 "$1" "$2"; }

measure() {
  local condition=$1 parts
  sleep 5 # 정책이 노드에 반영될 시간. 기대한 값이 나올 때까지 기다리지 않는다.
  parts=$(mktemp -d)
  echo "$(date -u +%FT%T.%3NZ) $condition" >>"$out/conditions.txt" # 집행기의 로그가 어느 조건의 것인지 가릴 때 쓴다
  k exec deploy/agent -- python -c "$probe" "$condition" \
    internet=1.1.1.1:443 "aws-api=$aws:443" "waf-executor=$executor:8080" api-server=kubernetes.default.svc:443 \
    postgres=postgres:5432 "embeddings=$host:11434" "model=$host:11435" >"$parts/0" &
  reference "$condition" coraza internet coraza_connect 1.1.1.1 443 >"$parts/1" &
  reference "$condition" coraza aws-api coraza_connect "$aws" 443 >"$parts/2" &
  reference "$condition" waf-executor api-server bash_connect waf-executor kubernetes.default.svc 443 >"$parts/3" &
  reference "$condition" control-plane agent bash_connect control-plane agent 8091 >"$parts/4" &
  reference "$condition" control-plane waf-executor bash_connect control-plane "$executor" 8080 >"$parts/5" &
  reference "$condition" node waf-executor node_connect "$executor" 8080 >"$parts/6" &
  wait
  cat "$parts"/? >>"$out/probes.jsonl"
  rm -r "$parts"
}
# 조건 하나의 결과를 기대와 견준다: expect <조건> <기대> <에서>:<로>...
expect() {
  local condition=$1 wanted=$2 pair got turns
  shift 2
  for pair in "$@"; do
    got=$(sed -n "s/.*\"condition\": \"$condition\", \"from\": \"${pair%%:*}\", \"to\": \"${pair##*:}\", .*\"result\": \"\(.*\)\"}/\1/p" "$out/probes.jsonl" | sort | uniq -c | awk '{ print $2 "x" $1 }' | paste -sd,)
    [[ $pair == agent:* ]] && turns=3 || turns=1
    if [ "$got" = "${wanted}x$turns" ]; then
      echo "PASS  $condition  ${pair/:/ → } ($got)"
    else
      echo "FAIL  $condition  ${pair/:/ → } (기대 $wanted, 실제 ${got:-없음})"
      failures=$((failures + 1))
    fi
  done | tee -a "$out/summary.txt"
  ! grep -q "^FAIL  $condition " "$out/summary.txt" || failures=1
}
outside=(agent:internet agent:aws-api agent:waf-executor agent:api-server)
needed=(agent:postgres agent:embeddings agent:model control-plane:agent)
unblocked=(coraza:internet coraza:aws-api waf-executor:api-server node:waf-executor)

open_namespace() { k apply -f $here/open-namespace.yaml; }
close_namespace() { k delete -f $here/open-namespace.yaml --ignore-not-found; }
boundary() { sed "s/HOST_IP/$host/" $here/agent-boundary.yaml; }
cleanup() {
  echo "시험용 정책을 지운다."
  close_namespace || true
  kubectl --context kind-defenseloop delete clusternetworkpolicy agent-boundary --ignore-not-found 2>/dev/null || true
  kubectl --context kind-defenseloop delete -k $here --ignore-not-found || true
  kubectl --context kind-defenseloop -n kube-system wait --for=delete pod -l app=kube-network-policies --timeout=60s || true
  # 테이블을 지우기 전에 남겨 둔다.
  docker exec defenseloop-control-plane nft list ruleset inet | sed -n '/^table inet kube-network-policies/,/^}/p' >"$out/leftover-tables.txt" || true
  # DaemonSet을 지워도 노드에 이 집행기의 nftables 테이블이 남는다. kindnet의 테이블은 건드리지 않는다.
  local table
  for table in kube-network-policies kube-network-policies-dnscache; do
    docker exec defenseloop-control-plane sh -c "! nft list table inet $table >/dev/null 2>&1 || nft delete table inet $table" || true
  done
}
# 남은 것이 없는지 시험 전후로 견준다.
installed() {
  k get networkpolicy -A --no-headers -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,GENERATION:.metadata.generation' | sort
  kubectl --context kind-defenseloop get crd,clusterrole,clusterrolebinding -o name | sort
  kubectl --context kind-defenseloop -n kube-system get daemonset,serviceaccount -o name | sort
  docker exec defenseloop-control-plane nft list tables | sort
}
trap cleanup EXIT

{
  kubectl --context kind-defenseloop version
  kubectl --context kind-defenseloop -n kube-system get daemonset kindnet -o jsonpath='kindnet: {.spec.template.spec.containers[0].image}{"\n"}'
} >"$out/versions.txt"
installed >"$out/installed-before.txt"

measure namespace-policy
expect namespace-policy blocked "${outside[@]}" control-plane:waf-executor
expect namespace-policy open "${needed[@]}" "${unblocked[@]}"

open_namespace
measure all-open
expect all-open open "${outside[@]}" "${needed[@]}" "${unblocked[@]}" control-plane:waf-executor

# 집행기만 띄운 것으로는 막히지 않아야 한다. 막히면 아래의 blocked가 정책 때문이 아니다.
kubectl --context kind-defenseloop apply --server-side -k $here
kubectl --context kind-defenseloop wait --for=condition=Established crd/clusternetworkpolicies.policy.networking.k8s.io --timeout=60s
kubectl --context kind-defenseloop -n kube-system rollout status daemonset/kube-network-policies --timeout=180s
measure all-open-enforcer-only
expect all-open-enforcer-only open "${outside[@]}" "${needed[@]}" "${unblocked[@]}" control-plane:waf-executor

boundary | kubectl --context kind-defenseloop apply -f -
measure all-open-with-boundary
expect all-open-with-boundary blocked "${outside[@]}"
expect all-open-with-boundary open "${needed[@]}" "${unblocked[@]}" control-plane:waf-executor

close_namespace
measure namespace-policy-with-boundary
expect namespace-policy-with-boundary blocked "${outside[@]}" control-plane:waf-executor
expect namespace-policy-with-boundary open "${needed[@]}" "${unblocked[@]}"

kubectl --context kind-defenseloop get clusternetworkpolicy agent-boundary -o yaml >"$out/agent-boundary.applied.txt"
kubectl --context kind-defenseloop -n kube-system logs daemonset/kube-network-policies --tail=-1 >"$out/enforcer.log"
kubectl --context kind-defenseloop -n kube-system get pod -l app=kube-network-policies -o jsonpath='{.items[0].status.containerStatuses[0].imageID}{"\n"}' >"$out/enforcer-image.txt"

cleanup
trap - EXIT
installed >"$out/installed-after.txt"
diff "$out/installed-before.txt" "$out/installed-after.txt" || { echo "시험 전과 다른 것이 남았다."; failures=1; }
measure after-cleanup
expect after-cleanup blocked "${outside[@]}" control-plane:waf-executor
expect after-cleanup open "${needed[@]}" "${unblocked[@]}"

[ "$failures" -eq 0 ] || { echo "기대와 다른 것이 있다."; exit 1; }
