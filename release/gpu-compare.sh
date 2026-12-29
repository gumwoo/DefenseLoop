#!/usr/bin/env bash
# GPU 서버에서 기본 모델과 어댑터를 비교한다. 순서와 멈출 조건은 docs/design/model-release.md에 있다.
#   gpu-compare.sh validation s1-v2=<어댑터 폴더> s1-v3=<어댑터 폴더>   검증 사건을 묻고 후보 하나를 고른다
#   gpu-compare.sh final s1-v2=<어댑터 폴더> s1-v3=<어댑터 폴더>        고른 후보에게 고정 테스트와 hold-out을 묻고 판정한다
#   gpu-compare.sh external s1-v2=<어댑터 폴더> s1-v3=<어댑터 폴더>     고른 후보에게 외부 시험 세트를 묻고 점수를 낸다. 판정과 상관없다
# 도중에 멈췄으면 같은 명령을 다시 부른다. 묻던 데부터 이어 간다. 어떻게 끝나든 기록을 S3에 올리고 30분 뒤 서버를 끈다(취소: sudo shutdown -c).
set -euo pipefail

cd "$(dirname "$0")/.."
stage=${1:-}
[[ "$stage" =~ ^(validation|final|external)$ && $# -ge 2 ]] || {
  echo "쓰는 법은 파일 앞에 있다."
  exit 2
}
shift
source /etc/defenseloop-gpu.env # BUCKET, RUNS
export PYTHONUNBUFFERED=1
round=experiments/run-a4-a5-gpu
outside=$RUNS/external # 외부 시험 세트의 입력과 답. 공격 값이 있어 저장소 밖에 둔다
log=$RUNS/compare-$stage-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$log"
exec > >(tee "$log/log.txt") 2>&1
shutdown -c 2>/dev/null || true # 앞 단계가 걸어 둔 끄기를 취소한다

tool() { uv run --frozen --project services/agent python "release/$1.py" "${@:2}"; }
finish() {
  code=$?
  for name in release-vllm release-gateway; do docker logs "$name" >"$log/$name.log" 2>&1 || true; done
  tool serve down || true
  echo "== $stage 끝(종료 코드 $code), $(date -u +%FT%TZ)"
  shutdown -h +30 || true
  cp -r "$round" "$log/round" || true
  [ "$stage" != external ] || [ ! -d "$outside/results" ] || cp -r "$outside/results" "$log/external-results" || true
  aws s3 cp --recursive --only-show-errors "$log" "s3://$BUCKET/$(basename "$log")/" ||
    echo "S3에 올리지 못했다. 서버의 $log 에 남아 있다."
  exit "$code"
}
trap finish EXIT

echo "== $stage 시작, $(date -u +%FT%TZ), $(git rev-parse HEAD)"
git status --short
for split in validation test holdout; do
  [ -s "$round/inputs/$split.jsonl" ] || { echo "$split 입력이 없다. PC에서 just release-prepare를 돌려 커밋한다."; exit 1; }
done
[ "$stage" = validation ] || [ -f "$round/choice.json" ] || { echo "validation을 먼저 끝낸다."; exit 1; }
[ "$stage" != final ] || rm -f "$round/gate.md" # 판정까지 가지 못했을 때 전의 판정이 남지 않게
if [ "$stage" = external ]; then
  want=$(python3 -c 'import json; print(json.load(open("eval/external-v1/inputs.json", encoding="utf-8"))["inputsSha256"])')
  echo "$want  $outside/inputs/external.jsonl" | sha256sum --check --quiet || { echo "외부 시험 세트의 입력이 없거나 다르다."; exit 1; }
fi

# 키는 이 서버 안에서만 쓴다.
key=$RUNS/model-key
[ -s "$key" ] || (umask 077 && printf 'Aa%s' "$(openssl rand -hex 16)" >"$key")
MODEL_API_KEY=$(cat "$key")
export MODEL_API_KEY MODEL_URL=http://127.0.0.1:8080/v1

tool serve up "$round" "$@"
tool serve exposure "$round"
base=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["base"])' "$round/server.json")
mapfile -t adapters < <(tool serve names "$@")
tool ask check "$base" "${adapters[@]}"

# 끝까지 물은 것은 건너뛴다.
finished() { grep -qs '"calls"' "$1/env.json"; }
one() { # <분할> <모델> <ID> [--no-documents]
  finished "$round/results/$1-${2//\//--}-ids-$3${4:+-no-rag}" || tool ask ask "$round" "$1" "$2" --ids "$3" "${@:4}"
}

if [ "$stage" = validation ]; then
  for ids in 1 2 3; do
    for model in "$base" "${adapters[@]}"; do one validation "$model" "$ids"; done
  done
  one validation "$base" 1 --no-documents
  [ -f "$round/choice.json" ] || tool gate choose "$round"
  cat "$round/choice.json"
  echo "고른 후보를 확인하고 final을 돌린다."
else
  # 지금 띄운 어댑터로 다시 고른다. 어댑터를 잘못 적었거나 choice.json을 손으로 바꿨으면 묻기 전에 멈춘다.
  tool gate confirm "$round" || { echo "validation 때와 같은 어댑터를 적고, 고른 후보를 손으로 바꿨으면 되돌린다."; exit 1; }
  chosen=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["chosen"])' "$round/choice.json")
  if [ "$stage" = external ]; then
    for model in "$base" "$chosen"; do
      finished "$outside/results/external-${model//\//--}-ids-1" ||
        tool ask ask "$round" external "$model" --ids 1 --outside "$outside"
    done
    tool external score "$round" "$outside"
    exit
  fi
  for split in test holdout; do
    for model in "$base" "$chosen"; do one "$split" "$model" 1; done
  done
  tool gate judge "$round" # 0 통과, 1 불통과, 2 확인하지 못함. 1은 다른 실패일 수도 있어 gate.md가 있는지 본다
fi
