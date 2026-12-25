#!/usr/bin/env bash
# kind의 로그 수집기 Pod에 로그 폭주를 읽히고 유실과 지연을 잰다. 설명은 README.md에 있다.
# kind를 바꾼다: 네임스페이스 flood-test에 Pod 둘, 정책, Secret을 만들었다가 끝나면 지운다. 다른 네임스페이스는 바꾸지 않는다.
# 빈 네임스페이스는 남는다. 네임스페이스 삭제는 사람이 한다(.claude/hooks/infra-guard.mjs).
# 저장소 루트에서 실행한다: bash experiments/run-kind-log-flood/run.sh <결과 폴더> [가짜 서버의 옵션...]
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Windows의 Git Bash가 컨테이너 안의 경로를 Windows 경로로 바꾸지 않게 한다

here=experiments/run-kind-log-flood
tools=experiments/run-log-flood-local
out=${1:?결과 폴더를 적는다}
shift
[ $# -gt 0 ] || set -- --start-in 120
mkdir -p "$out"
[ -z "$(ls -A "$out")" ] || { echo "$out이 비어 있지 않다. 앞 실행의 결과와 섞인다." >&2; exit 1; }

kc() { kubectl --context kind-defenseloop "$@"; }
k() { kc -n flood-test "$@"; }
others() { kc get pods -A --no-headers -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,RESTARTS:.status.containerStatuses[*].restartCount' | grep -v '^flood-test ' | sort; }

# 쿠버네티스가 네임스페이스마다 넣는 kube-root-ca.crt는 뺀다.
ours() { k get pod,service,networkpolicy,secret,configmap -o name | grep -v '^configmap/kube-root-ca.crt$' || true; }
cleanup() {
  echo "시험에 띄운 것을 지운다."
  k delete --ignore-not-found --timeout=90s -f "$here/log-collector.yaml" -f "$here/flood.yaml" || true
  k delete --ignore-not-found secret/flood-db configmap/flood-tools || true
  [ -z "$(ours)" ] && echo "flood-test는 비었다. 네임스페이스는 사람이 지운다." || { echo "flood-test에 남은 것:"; ours; } >&2
}

if kc get namespace flood-test >/dev/null 2>&1; then
  [ -z "$(ours)" ] || { echo "네임스페이스 flood-test가 비어 있지 않다. 이 스크립트가 만든 것이 아닐 수 있어 멈춘다." >&2; exit 1; }
else
  kc create namespace flood-test
fi
others >"$out/others-before.txt"
trap cleanup EXIT

# 비밀번호는 이 Secret에만 있고 끝나면 지워진다. 인자로 넘기면 프로세스 목록에 보이므로 표준 입력으로 넣는다.
password() { head -c 24 /dev/urandom | base64 | tr -d '/+=\n'; }
collector=$(password)
k create -f - <<SECRET
{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "flood-db"}, "stringData": {"owner": "$(password)", "collector": "$collector"}}
SECRET
k create configmap flood-tools --from-file="$tools/flood.py" --from-file="$tools/log_server.py" --from-file="$tools/measure.py"
k apply -f "$here/flood.yaml"
k wait --for=condition=Ready pod/postgres --timeout=120s
# 앱의 계정은 스키마를 올리기 전에 만든다. just local-roles와 같은 순서다.
k exec -i postgres -- psql -q -v ON_ERROR_STOP=1 -U defenseloop -d defenseloop_flood >/dev/null \
  <<<"CREATE ROLE defenseloop_log_collector LOGIN PASSWORD '$collector';"
args=$(printf '"%s", ' "$@")
sed "s/SERVER_ARGS/${args%, }/" "$here/log-collector.yaml" | k apply -f -
k wait --for=condition=Ready pod/log-collector --timeout=240s

record() { k exec log-collector -c log-server -- cat "/records/run/$1"; }
cgroup() { k exec "$1" -c "$2" -- cat "/sys/fs/cgroup/$3"; }
record run.json >"$out/run.json"
# Windows의 Python은 줄 끝에 \r을 붙인다.
read -r start end <<<"$(python -c 'import json, sys
flood = json.load(open(sys.argv[1], encoding="utf-8"))["flood"]
start = flood["start_ms"] // 1000
print(start, start + flood["seconds"])' "$out/run.json" | tr -d '\r')"
[ "$(date +%s)" -lt "$start" ] || { echo "앱이 뜨기 전에 로그가 생기기 시작했다. --start-in을 늘린다." >&2; exit 1; }
{
  git log -1 --format='commit %H'
  git status --short -- "$here/flood.yaml" "$here/log-collector.yaml" "$here/run.sh" "$tools" | sed 's/^/바뀐 파일 /'
  echo "가짜 서버의 옵션: $*"
  k get pods -o jsonpath='{range .items[*].status.containerStatuses[*]}{.name}{" "}{.imageID}{"\n"}{end}'
  docker info --format 'Docker CPU {{.NCPU}} memory {{.MemTotal}}'
} >"$out/env.txt"

# 폭주하는 동안은 재지 않는다. 재는 일이 앱과 CPU를 나눠 쓴다. 15초마다 메모리와 CPU, 이 PC의 빈 메모리만 적는다.
sample() {
  local pair pod container
  for pair in log-collector/app log-collector/log-server postgres/postgres; do
    pod=${pair%/*} container=${pair#*/}
    printf '{"at": %s, "container": "%s", "memory": %s, "cpuMicros": %s}\n' "$(date +%s)" "$container" \
      "$(cgroup "$pod" "$container" memory.current)" "$(cgroup "$pod" "$container" cpu.stat | awk '$1 == "usage_usec" { print $2 }')"
  done >>"$out/usage.jsonl"
  printf '{"at": %s, "pcFreeMemoryKB": %s}\n' "$(date +%s)" "$(awk '$1 == "MemFree:" { print $2 }' /proc/meminfo)" >>"$out/usage.jsonl"
}
echo "로그가 $(date -d "@$start" +%T)부터 $(date -d "@$end" +%T)까지 생긴다."
while [ "$(date +%s)" -lt $((end + 25)) ]; do # 로그는 생긴 뒤 20초 안에 저장된다
  sample
  sleep 15
done

# README의 세 조건이 될 때까지 잰다. 마지막에 잰 것이 결과다.
finished=
for _ in $(seq 40); do
  # 재는 동안 쓰는 메모리가 섞이지 않게 앱과 DB의 최대는 재기 전에 읽는다.
  for pair in log-collector/app postgres/postgres; do
    echo "${pair#*/} memory.peak $(cgroup "${pair%/*}" "${pair#*/}" memory.peak)"
  done >"$out/memory-peak.txt"
  k exec log-collector -c log-server -- python /flood/measure.py /records/run >"$out/report.json"
  if python -c 'import json, sys
r = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(not (r["everyLogStored"] and r["notReadYet"] == 0 and r["groupDelaySeconds"]["logs"] == r["inDb"]))' "$out/report.json"; then
    finished=yes
    break
  fi
  sample
  sleep 15
done

record calls.jsonl >"$out/calls.jsonl"
k logs log-collector -c app >"$out/app.log"
{
  k get pods -o jsonpath='{range .items[*].status.containerStatuses[*]}{.name}{" restarts "}{.restartCount}{" lastState "}{.lastState}{"\n"}{end}'
  cgroup log-collector app memory.events
} >"$out/pods-after.txt"
k exec -i postgres -- env PGOPTIONS='-c default_transaction_read_only=on' psql -U defenseloop -d defenseloop_flood -X -P pager=off >"$out/db.txt" <<'SQL'
SELECT action, count(*), count(grouped_at) AS grouped, count(incident_id) AS with_incident FROM waf_event GROUP BY 1 ORDER BY 1;
SELECT count(*), count(DISTINCT source_event_id) AS keys, count(DISTINCT client_ip) AS client_ips FROM waf_event;
SELECT i.state, w.request_count, w.attached_count, i.title FROM incident i JOIN waf_incident w ON w.incident_id = i.id ORDER BY i.created_at;
SELECT db_account, action, from_state, to_state, count(*) FROM audit_log GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4;
SELECT count(*) AS jobs FROM job;
SELECT pg_size_pretty(pg_total_relation_size('waf_event')) AS waf_event_size;
SHOW fsync;
SHOW synchronous_commit;
SELECT version();
SQL
# 지연을 다시 계산할 수 있게 줄마다 시각을 남긴다. experiments/run-log-flood-local의 rows.csv.gz와 같은 형식이다.
k exec -i postgres -- env PGOPTIONS='-c default_transaction_read_only=on' psql -q -U defenseloop -d defenseloop_flood -X <<'SQL' | gzip -n >"$out/rows.csv.gz"
COPY (SELECT client_ip, floor(extract(epoch FROM occurred_at) * 1000)::bigint AS occurred_at_ms,
             floor(extract(epoch FROM ingested_at) * 1000)::bigint AS ingested_at_ms,
             floor(extract(epoch FROM grouped_at) * 1000)::bigint AS grouped_at_ms
      FROM waf_event ORDER BY occurred_at, client_ip) TO STDOUT WITH (FORMAT csv, HEADER);
SQL
others >"$out/others-after.txt"
diff "$out/others-before.txt" "$out/others-after.txt" || echo "시험하는 동안 다른 Pod가 바뀌었다." >&2
[ -n "$finished" ] || { echo "10분을 더 기다려도 다 들어오지 않았다. report.json과 app.log를 본다." >&2; exit 1; }
