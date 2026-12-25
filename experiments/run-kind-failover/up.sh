#!/usr/bin/env bash
# 평소 쓰는 kind(defenseloop)를 멈추고 시험용 kind(defenseloop-failover)를 띄운다. 지우는 것은 없다. 설명은 README.md에 있다.
# 저장소 루트에서 실행한다: bash experiments/run-kind-failover/up.sh <작업 폴더> <.env의 경로>
# 작업 폴더에는 DB 백업과 kubeconfig를 둔다. 저장소 밖이어야 한다.
set -euo pipefail
unset KUBECONFIG # 앞 실행의 시험용을 가리키고 있으면 평소 쓰는 클러스터에 닿지 못한다
export MSYS_NO_PATHCONV=1 # Windows의 Git Bash가 컨테이너 안의 경로를 Windows 경로로 바꾸지 않게 한다

here=experiments/run-kind-failover
cluster=defenseloop-failover
usual=defenseloop-control-plane
work=${1:?작업 폴더를 적는다}
env=${2:?.env의 경로를 적는다}
mkdir -p "$work"
# kubectl과 kind는 Windows 프로그램이라 /c/...를 읽지 못한다.
if command -v cygpath >/dev/null; then work=$(cygpath -m "$work"); fi
[ ! -e "$work/kubeconfig" ] || { echo "$work에 앞 실행의 kubeconfig가 있다. down.sh를 먼저 돌린다." >&2; exit 1; }
if git -C "$work" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "$work는 저장소 안이다. DB 백업이 커밋될 수 있어 멈춘다." >&2
  exit 1
fi

# 모델이 떠 있으면 규칙 분석으로 넘어가는지 볼 수 없다. 다른 작업이 띄운 것일 수 있어 끄지 않고 멈춘다.
if curl -s -m 3 -o /dev/null http://127.0.0.1:11435/; then
  echo "모델 서버(11435)가 떠 있다. 끈 뒤에 다시 한다." >&2
  exit 1
fi

trap '[ $? -eq 0 ] || echo "끝까지 가지 못했다. 되돌리려면: bash $here/down.sh $work" >&2' EXIT

if [ "$(docker inspect -f '{{.State.Running}}' "$usual")" = true ]; then
  echo "평소 쓰는 kind의 DB를 백업하고 멈춘다."
  dump="$work/defenseloop-$(date +%Y%m%d-%H%M%S)"
  kubectl --context kind-defenseloop -n defenseloop exec postgres-0 -- pg_dump -U defenseloop -d defenseloop -Fc >"$dump.dump"
  # 끝까지 읽어 본다. 목록은 파일 앞쪽에 있어서 뒤가 잘려도 목록만으로는 알 수 없다.
  kubectl --context kind-defenseloop -n defenseloop exec -i postgres-0 -- pg_restore -f - <"$dump.dump" >"$dump.sql"
  grep -q '^COPY public.incident ' "$dump.sql"
  grep -q 'PostgreSQL database dump complete' "$dump.sql"
  docker inspect "$usual" --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}' >"$work/usual-ip"
  # kind가 만든 노드는 유예가 1초라 그냥 멈추면 PostgreSQL이 강제로 끝난다.
  docker stop -t 60 "$usual" >/dev/null
elif [ ! -s "$work/usual-ip" ]; then
  echo "평소 쓰는 kind가 이미 멈춰 있고 $work에 백업이 없다. 켠 뒤에 다시 한다." >&2
  exit 1
fi

free=$(docker run --rm --entrypoint sh postgres:17-alpine -c "awk '/MemAvailable/ {print int(\$2/1024)}' /proc/meminfo")
echo "Docker VM에 남은 메모리: ${free}MiB"
[ "$free" -ge 4096 ] || { echo "4GiB보다 적다. 다른 컨테이너를 정리한 뒤에 한다." >&2; exit 1; }

just images

# 다른 세션이 쓰는 kubeconfig의 현재 context를 바꾸지 않는다.
export KUBECONFIG="$work/kubeconfig"
kind create cluster --config "$here/kind-cluster.yaml" --kubeconfig "$KUBECONFIG"
kc() { kubectl --context "kind-$cluster" "$@"; }

# worker에는 실행기만, control-plane 노드에는 나머지를 놓는다.
kc taint node "$cluster-control-plane" node-role.kubernetes.io/control-plane:NoSchedule-
for node in "$cluster-worker" "$cluster-worker2"; do
  kc taint node "$node" defenseloop/executor=only:NoSchedule
  kc label node "$node" defenseloop/executor=true
  # 노드를 죽였을 때 Docker가 다시 띄우지 않게 한다.
  docker update --restart=no "$node" >/dev/null
done

# worker가 taint보다 먼저 들어왔으면 이 둘이 worker에 놓였을 수 있다. 다시 띄우면 control-plane 노드로 간다.
kc -n kube-system rollout restart deployment/coredns
kc -n local-path-storage rollout restart deployment/local-path-provisioner
kc -n kube-system rollout status deployment/coredns --timeout=180s
kc -n local-path-storage rollout status deployment/local-path-provisioner --timeout=180s

just kind_cluster="$cluster" local-up
just kind_cluster="$cluster" local-roles agent "$env"
kc apply -k "$here"
for deployment in waf-executor agent; do kc -n defenseloop rollout status "deployment/$deployment" --timeout=300s; done
kc get pods -A -o wide
