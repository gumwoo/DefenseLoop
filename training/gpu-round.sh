#!/usr/bin/env bash
# GPU 서버에서 회차의 한 단계를 돌린다. 순서와 멈출 조건은 infra/terraform/gpu-standalone/README.md에 있다.
#   gpu-round.sh check s1-v2    training/s1-v2의 레코드 8건으로 학습하고, 그 어댑터를 vLLM에 올려 본다
#   gpu-round.sh full s1-v2     레코드 전부로 학습하고 vLLM에 올려 본다. 같은 판의 check를 통과해야 시작한다
# 하나라도 실패하면 거기서 멈춘다. 어떻게 끝나든 기록을 S3에 올리고 30분 뒤 서버를 끈다(취소: sudo shutdown -c).
set -euo pipefail

cd "$(dirname "$0")/.."
stage=${1:-}
version=${2:-}
records=training/$version/records.jsonl
[[ "$stage" =~ ^(check|full)$ && "$version" =~ ^s1-v[0-9]+$ && -f "$records" ]] || {
  echo "쓰는 법은 파일 앞에 있다."
  exit 2
}
source /etc/defenseloop-gpu.env # BUCKET, RUNS
export PYTHONUNBUFFERED=1 # 걸음마다의 손실이 바로 보이게

out=$RUNS/$stage-$version-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$out"
# 서비스를 멈추면 tee도 함께 신호를 받는다. tee가 먼저 죽으면 아래 finish가 기록을 올리지 못한다.
exec > >(trap "" TERM INT; exec tee "$out/log.txt") 2>&1
shutdown -c 2>/dev/null || true # 앞 단계가 걸어 둔 끄기를 취소한다

nvidia-smi --query-gpu=timestamp,memory.used,utilization.gpu,power.draw,temperature.gpu --format=csv -l 5 >"$out/gpu.csv" &
sampler=$!
finish() {
  code=$?
  kill "$sampler" 2>/dev/null || true
  echo "== $stage $version 끝(종료 코드 $code), $(date -u +%FT%TZ)"
  shutdown -h +30 || true
  # 고른 어댑터는 adapter에, epoch마다의 어댑터는 trainer에 있다. 확인용(check)의 trainer는 비어 있다.
  aws s3 cp --recursive --only-show-errors "$out" "s3://$BUCKET/$(basename "$out")/" ||
    echo "S3에 올리지 못했다. 서버의 $out 에 남아 있다."
  exit "$code"
}
trap finish EXIT
# 서비스를 멈춰 끝났을 때 종료 코드가 0으로 남지 않게 한다.
trap 'exit 143' INT TERM

lora() { uv run --frozen --project training python training/train_lora.py "$@"; }

echo "== $stage $version 시작, $(date -u +%FT%TZ), $(git rev-parse HEAD)"
git status --short
nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv
uv run --frozen --project services/agent python training/build_records.py export "$version" "$out/records.jsonl"

# 같은 코드와 같은 데이터로 확인을 통과했을 때만 본 학습을 한다. 판마다 한 줄씩 남는다.
stamp="$(git rev-parse HEAD) $(git diff HEAD | sha256sum) $(sha256sum <"$out/records.jsonl")"
if [ "$stage" = check ]; then
  lora train cloud-4b "$out/records.jsonl" "$out"
else
  grep -qxF "$stamp" "$RUNS/passed" 2>/dev/null || { echo "지금 코드와 데이터로 check를 통과한 적이 없다."; exit 1; }
  # 그룹과 판은 원래 레코드에서 읽는다. 내보낸 파일과 다른 판이면 여기서 멈춘다.
  lora fit cloud-4b "$out/records.jsonl" "$out" "$records"
fi
lora reload cloud-4b "$out/records.jsonl" "$out"
uv run --frozen --project services/agent python training/vllm_check.py run "$out/records.jsonl" "$out"
if [ "$stage" = check ]; then
  echo "$stamp" >>"$RUNS/passed"
  python3 -c 'import json, statistics, sys; print("한 건에 걸린 시간의 중앙값(초):", round(statistics.median(json.load(open(sys.argv[1]))["stepSeconds"]), 1))' "$out/train.json"
fi
echo "모두 통과했다."
