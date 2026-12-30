#!/usr/bin/env bash
# GPU 서버에서 재학습한 어댑터에 묻고 판정한다. 무엇을 어떤 순서로 묻는지는 README.md의 "서버에서 돌리기"에 있다.
#   systemd-run --unit=round --collect bash -c 'cd /opt/defenseloop-retrain && bash training/gpu-round.sh check s1-v3 &&
#     bash training/gpu-round.sh full s1-v3 && bash experiments/run-retrain-gpu/retrain.sh s1-v3'
# 학습은 가장 늦은 $RUNS/full-<버전>-*의 것을 쓴다. 도중에 멈췄으면 이 스크립트만 다시 부른다. 묻던 데부터 이어 간다.
# 어떻게 끝나든 판정까지 내고 기록을 S3에 올린다. 다 물었으면 5분 뒤, 아니면 20분 뒤 서버를 끈다(취소: sudo shutdown -c).
# 서버가 스스로 꺼지기(max_hours) 20분 전에는 묻던 것도 멈춘다.
set -euo pipefail

cd "$(dirname "$0")/../.."
version=${1:-}
[[ "$version" =~ ^s1-v[34]$ ]] || {
  echo "쓰는 법은 파일 앞에 있다."
  exit 2
}
source "${GPU_ENV:-/etc/defenseloop-gpu.env}" # BUCKET, RUNS
export PYTHONUNBUFFERED=1 PYTHONUTF8=1
here=experiments/run-retrain-gpu
log=$RUNS/retrain-$version-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$log"
# systemctl stop은 tee에도 TERM을 보낸다. tee가 먼저 죽으면 finish가 첫 echo에서 끝나 올리지도 끄지도 못한다.
exec > >(trap "" TERM INT; exec tee "$log/log.txt") 2>&1

on_for() { echo $(($(date +%s) - $(date -d "$(uptime -s)" +%s))); } # 켠 지 몇 초인지
hours=$(sed -n 's/^OnBootSec=\([0-9]*\)h$/\1/p' "${STOP_TIMER:-/etc/systemd/system/defenseloop-stop.timer}")
limit=$((${hours:?스스로 꺼지는 시각을 읽지 못했다} * 3600 - 20 * 60))

tool() { uv run --frozen --project services/agent python "$@"; }
keep_logs() { for name in release-vllm release-gateway; do docker logs "$name" >>"$log/$name.log" 2>&1 || true; done; }
finish() {
  code=$?
  keep_logs
  tool release/serve.py down || true
  tool "$here/retrain.py" judge "$version" >/dev/null || echo "판정하지 못했다."
  echo "== 끝(종료 코드 $code), 켠 지 $(($(on_for) / 60))분, $(date -u +%FT%TZ)"
  if [ "$code" = 0 ]; then shutdown -h +5; else shutdown -h +20; fi || true
  for part in results new-requests/results new-requests/server.json server.json exposure.json; do
    [ ! -e "$here/$part" ] || cp -r "$here/$part" "$log/${part//\//-}" || true
  done
  aws s3 cp --recursive --only-show-errors "$log" "s3://$BUCKET/$(basename "$log")/" ||
    echo "S3에 올리지 못했다. 서버의 $log 에 남아 있다."
  exit "$code"
}
trap finish EXIT
trap 'exit 143' INT TERM
shutdown -c 2>/dev/null || true # 학습 단계가 걸어 둔 끄기를 취소한다

echo "== $version 묻기 시작, 켠 지 $(($(on_for) / 60))분, $(date -u +%FT%TZ), $(git rev-parse HEAD)"
git status --short
runs=("$RUNS/full-$version-"*/)
run=${runs[-1]%/}
[ -d "$run" ] || { echo "$version을 학습한 폴더가 없다."; exit 1; }
echo "학습 폴더: $run"
mapfile -t adapters < <(tool "$here/retrain.py" epochs "$version" "$run")
[ "${#adapters[@]}" -ge 1 ] || exit 1

# 키는 이 서버 안에서만 쓴다.
MODEL_API_KEY=Aa$(openssl rand -hex 16)
export MODEL_API_KEY MODEL_URL=http://127.0.0.1:8080/v1

# 끊기면 서버를 새로 띄워 세 번까지 이어 묻는다. 3은 재는 방법이 틀렸다는 뜻이라 되풀이하지 않는다.
asked=1
for attempt in 1 2 3; do
  [ "$(on_for)" -lt "$limit" ] || break
  tool release/serve.py up "$here" "${adapters[@]}" ${FAKE:+--fake}
  tool release/serve.py exposure "$here"
  left=$((limit - $(on_for)))
  [ "$left" -gt 0 ] || break
  asked=0
  timeout --kill-after=30 "$left" uv run --frozen --project services/agent python "$here/retrain.py" ask "$version" ||
    asked=$?
  [ "$asked" != 0 ] || break
  echo "== $attempt번째에 멈췄다(종료 코드 $asked)"
  [ "$asked" != 3 ] || break
  keep_logs
done
exit "$asked"
