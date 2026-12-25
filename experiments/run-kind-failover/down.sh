#!/usr/bin/env bash
# 시험용 kind(defenseloop-failover)를 지우고 평소 쓰는 kind(defenseloop)를 다시 켠다. 시험용의 DB와 로그는 되살릴 수 없다.
# 저장소 루트에서 실행한다: bash experiments/run-kind-failover/down.sh <up.sh에 준 작업 폴더>
set -euo pipefail
unset KUBECONFIG # 시험용을 가리키고 있으면 평소 쓰는 클러스터에 닿지 못한다

usual=defenseloop-control-plane
work=${1:?작업 폴더를 적는다}

kind delete cluster --name defenseloop-failover --kubeconfig "$work/kubeconfig"
rm -f "$work/kubeconfig"

docker start "$usual" >/dev/null
kc() { kubectl --context kind-defenseloop "$@"; }
# 다시 켠 직후에는 API 서버가 멈추기 전의 상태로 답한다. DB가 실제로 답할 때까지 기다린다.
for try in $(seq 150); do
  kc -n defenseloop exec postgres-0 -- pg_isready -q -U defenseloop >/dev/null 2>&1 && break
  [ "$try" -lt 150 ] || { echo "5분이 지나도 DB가 답하지 않는다. 클러스터는 켜져 있다." >&2; exit 1; }
  sleep 2
done
# up.sh가 평소 쓰는 kind를 멈추기 전에 깨졌으면 이 파일이 없다. 그때는 주소가 바뀔 일도 없다.
before=$(cat "$work/usual-ip" 2>/dev/null || true)
after=$(docker inspect "$usual" --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}')
if [ -n "$before" ] && [ "$before" != "$after" ]; then
  # NetworkPolicy에는 노드 주소가 들어 있다(deploy/overlays/local/roles/host-egress.yaml). 맞추기 전에는 앱이 뜨지 못하므로 기다리지 않는다.
  mode=rules
  if kc -n defenseloop get configmap analysis -o jsonpath='{.data}' | grep -q AGENT_URL; then mode=agent; fi
  echo "노드 주소가 $before에서 $after로 바뀌었다. 실행기와 로그 수집기는 API 서버를 부르지 못해 뜨지 않는다. 다시 돌린다: just local-roles $mode <.env의 경로>"
  echo "이때 이미지도 지금 빌드된 것으로 바뀐다."
else
  sleep 20 # kubelet이 Pod의 새 상태를 알리기 전에는 멈추기 전의 Ready가 그대로 보인다
  for deployment in lab/juice-shop lab/coraza defenseloop/control-plane defenseloop/log-collector defenseloop/waf-executor defenseloop/agent; do
    kc -n "${deployment%/*}" rollout status "deployment/${deployment#*/}" --timeout=300s
  done
fi
rm -f "$work/usual-ip" # 다음에 up.sh가 이번 백업을 새 백업으로 여기지 않게 한다
kc -n defenseloop exec postgres-0 -- psql -U defenseloop -d defenseloop -X -At -c 'SELECT state, count(*) FROM incident GROUP BY 1 ORDER BY 1'
