#!/usr/bin/env bash
# 시험용 kind(defenseloop-network-policy)를 평소 쓰는 kind(defenseloop) 옆에 띄운다. 평소 쓰는 것은 건드리지 않는다. 설명은 README.md에 있다.
# 저장소 루트에서 실행한다: bash experiments/run-kind-network-policy/up.sh <작업 폴더> <.env의 경로>
# 작업 폴더에는 kubeconfig를 둔다. 저장소 밖이어야 한다. .env에서는 콘솔 계정의 비밀번호 해시만 읽는다.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Windows의 Git Bash가 컨테이너 안의 경로를 Windows 경로로 바꾸지 않게 한다

here=experiments/run-kind-network-policy
cluster=defenseloop-network-policy
work=${1:?작업 폴더를 적는다}
env=${2:?.env의 경로를 적는다}
mkdir -p "$work"
# kubectl과 kind는 Windows 프로그램이라 /c/...를 읽지 못한다.
if command -v cygpath >/dev/null; then work=$(cygpath -m "$work"); fi
[ ! -e "$work/kubeconfig" ] || { echo "$work에 앞 실행의 kubeconfig가 있다. 시험용 클러스터를 지우고 이 파일도 지운다(README.md)." >&2; exit 1; }
if git -C "$work" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "$work는 저장소 안이다. kubeconfig가 커밋될 수 있어 멈춘다." >&2
  exit 1
fi

free=$(docker run --rm --entrypoint sh postgres:17-alpine -c "awk '/MemAvailable/ {print int(\$2/1024)}' /proc/meminfo")
echo "Docker VM에 남은 메모리: ${free}MiB"
[ "$free" -ge 4096 ] || { echo "4GiB보다 적다. 다른 컨테이너를 정리한 뒤에 한다." >&2; exit 1; }

just images

# 다른 세션이 쓰는 kubeconfig의 현재 context를 바꾸지 않는다.
export KUBECONFIG="$work/kubeconfig"
trap '[ $? -eq 0 ] || echo "끝까지 가지 못했다. 지우려면: kind delete cluster --name $cluster --kubeconfig $KUBECONFIG" >&2' EXIT
kind create cluster --config "$here/kind-cluster.yaml" --kubeconfig "$KUBECONFIG"
just kind_cluster="$cluster" local-up
just kind_cluster="$cluster" local-roles rules "$env"
just kind_cluster="$cluster" local-shop
checked="$work/local-roles-check.log"
if ! just kind_cluster="$cluster" local-roles-check | tee "$checked"; then
  grep -q '^실패 ' "$checked" || exit 1 # 끝까지 점검하지 못했다
  # 이 PC에 Ollama가 없으면 에이전트에서 나가는 이 둘은 실패한다. 이 시험은 모델을 쓰지 않으므로 넘어간다.
  ! grep '^FAIL' "$checked" | grep -vE '^FAIL  에이전트 → (모델|임베딩) 서버 ' || exit 1
fi
