#!/usr/bin/env bash
# GPU 서버에서 줄이지 않은 모델에 학습한 레코드를 다시 묻는다. 방법과 판정 기준은 README.md의 "줄이지 않은 모델에 다시 묻기"에 있다.
#   systemd-run --unit=round --collect bash <저장소>/experiments/probe-attack-or-benign/bf16.sh
# 도중에 멈췄으면 같은 명령을 다시 부른다. 묻던 데부터 이어 간다. 어떻게 끝나든 기록을 S3에 올린다.
# 다 물었으면 5분 뒤, 아니면 20분 뒤 서버를 끈다(취소: sudo shutdown -c). 그와 별개로 켠 지 85분이 되면 끈다.
set -euo pipefail

cd "$(dirname "$0")/../.."
source "${GPU_ENV:-/etc/defenseloop-gpu.env}" # BUCKET, RUNS
export PYTHONUNBUFFERED=1 PYTHONUTF8=1
here=experiments/probe-attack-or-benign
out=$here/results/bf16
log=$RUNS/probe-bf16-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$log" "$out"
# systemctl stop은 tee에도 TERM을 보낸다. tee가 먼저 죽으면 finish가 첫 echo에서 끝나 올리지도 끄지도 못한다.
exec > >(trap "" TERM INT; exec tee "$log/log.txt") 2>&1

on_for() { echo $(($(date +%s) - $(date -d "$(uptime -s)" +%s))); } # 켠 지 몇 초인지

tool() { uv run --frozen --project services/agent python "$@"; }
keep_logs() { for name in release-vllm release-gateway; do docker logs "$name" >>"$log/$name.log" 2>&1 || true; done; }
finish() {
  code=$?
  keep_logs
  tool release/serve.py down || true
  echo "== 끝(종료 코드 $code), 켠 지 $(($(on_for) / 60))분, $(date -u +%FT%TZ)"
  if [ "$code" = 0 ]; then shutdown -h +5; else shutdown -h +20; fi || true
  cp -r "$out" "$log/bf16" || true
  aws s3 cp --recursive --only-show-errors "$log" "s3://$BUCKET/$(basename "$log")/" ||
    echo "S3에 올리지 못했다. 서버의 $log 에 남아 있다."
  exit "$code"
}
trap finish EXIT
trap 'exit 143' INT TERM
shutdown -c 2>/dev/null || true

echo "== 시작, 켠 지 $(($(on_for) / 60))분, $(date -u +%FT%TZ), $(git rev-parse HEAD)"
[ "$(on_for)" -lt $((55 * 60)) ] || { echo "켠 지 55분이 지나 물을 시간이 거의 없다. 껐다가 다시 켠다."; exit 1; }
systemctl is-active --quiet probe-stop.timer || systemd-run --unit=probe-stop --on-boot=85m systemctl poweroff
adapters=()
for version in s1-v2 s1-v3; do
  found=("$RUNS/full-$version-"*/adapter)
  [ "${#found[@]}" = 1 ] && [ -d "${found[0]}" ] || { echo "$version 어댑터가 하나가 아니다: ${found[*]}"; exit 1; }
  adapters+=("$version=${found[0]}")
done

# 키는 이 서버 안에서만 쓴다.
MODEL_API_KEY=Aa$(openssl rand -hex 16)
export MODEL_API_KEY MODEL_URL=http://127.0.0.1:8080/v1

# 켠 지 70분까지만 묻는다. 끊기면 서버를 새로 띄워 세 번까지 이어 묻는다. 3은 재는 방법이 틀렸다는 뜻이라 되풀이하지 않는다.
asked=1
for attempt in 1 2 3; do
  [ "$(on_for)" -lt $((70 * 60)) ] || break
  tool release/serve.py up "$out" "${adapters[@]}" ${FAKE:+--fake}
  tool release/serve.py exposure "$out"
  left=$((70 * 60 - $(on_for)))
  [ "$left" -gt 0 ] || break
  asked=0
  timeout --kill-after=30 "$left" uv run --frozen --project services/agent python "$here/bf16.py" ask "$out" || asked=$?
  [ "$asked" != 0 ] || break
  echo "== $attempt번째에 멈췄다(종료 코드 $asked)"
  [ "$asked" != 3 ] || break
  keep_logs
done
tool "$here/bf16.py" judge "$out"
exit "$asked"
