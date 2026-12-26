#!/usr/bin/env bash
# 예행연습에서 생긴 사건의 기록을 DB에서 읽어 파일로 남긴다. 읽기 전용으로 붙는다. 시각은 UTC다.
# 사람이 콘솔에 적은 결정 사유는 옮기지 않는다.
# 저장소 루트에서 실행한다: bash experiments/run-demo-rehearsal/save.sh <결과 폴더> <이때부터 생긴 사건(UTC)>
set -euo pipefail
export MSYS_NO_PATHCONV=1
out=${1:?결과 폴더를 적는다}
since=${2:?시작 시각을 적는다}
mkdir -p "$out"
kubectl --context kind-defenseloop -n defenseloop exec -i postgres-0 -- env PGOPTIONS='-c default_transaction_read_only=on' \
  psql -U defenseloop -d defenseloop -X -a -v ON_ERROR_STOP=1 -P pager=off >"$out/db.txt" <<SQL
SET TIME ZONE 'UTC';
SELECT i.id, i.title, i.state, r.analyzer, i.created_at, i.state_changed_at FROM incident i LEFT JOIN analysis_result r ON r.id = i.analysis_result_id WHERE i.created_at >= '$since' ORDER BY i.created_at;
SELECT a.id, left(a.subject_id, 8) AS incident, a.occurred_at, a.db_account, a.actor, a.action, a.from_state, a.to_state, CASE WHEN a.actor LIKE 'user:%' THEN '(사람이 적은 결정 사유)' ELSE a.reason END AS reason FROM audit_log a WHERE a.occurred_at >= '$since' ORDER BY a.id;
SELECT left(j.incident_id::text, 8) AS incident, j.kind, j.state, j.attempt, j.created_at, j.updated_at, j.last_error FROM job j JOIN incident i ON i.id = j.incident_id WHERE i.created_at >= '$since' ORDER BY j.created_at;
SELECT left(incident_id::text, 8) AS incident, kind, asset_id, left(spec_sha256, 12) AS sha256, created_at, spec FROM policy_revision WHERE created_at >= '$since' ORDER BY created_at;
SELECT left(incident_id::text, 8) AS incident, asset_id, left(from_sha256, 12) AS "from", left(to_sha256, 12) AS "to", created_at FROM policy_write_intent WHERE created_at >= '$since' ORDER BY created_at;
SELECT left(r.incident_id::text, 8) AS incident, c.rule_action, c.rule_ids, c.kept_rule_ids, c.uncovered_requests, c.created_at FROM policy_change c JOIN analysis_result r ON r.id = c.analysis_result_id WHERE c.created_at >= '$since' ORDER BY c.created_at;
SELECT left(r.incident_id::text, 8) AS incident, c.policy_name, c.sources_before, c.sources_after, c.created_at FROM network_policy_change c JOIN analysis_result r ON r.id = c.analysis_result_id WHERE c.created_at >= '$since' ORDER BY c.created_at;
SELECT r.started_at, r.finished_at, left(r.policy_revision_id::text, 8) AS revision, c.name, c.allowed, c.result, c.attempts FROM connectivity_run r JOIN connectivity_check c ON c.run_id = r.id WHERE r.started_at >= '$since' ORDER BY r.started_at, c.name;
SELECT left(m.incident_id::text, 8) AS incident, m.attempt, m.outcome, m.reason, m.model, m.prompt_version, m.seconds, m.prompt_tokens, m.completion_tokens, m.recorded_at FROM model_call m WHERE m.recorded_at >= '$since' ORDER BY m.recorded_at;
SELECT left(r.incident_id::text, 8) AS incident, r.analyzer, r.received_at, r.raw FROM analysis_result r JOIN incident i ON i.id = r.incident_id WHERE i.created_at >= '$since' ORDER BY r.received_at;
SELECT left(w.incident_id::text, 8) AS incident, w.occurred_at, w.http_method, w.path, w.query, w.action, w.terminating_rule_id FROM waf_event w JOIN incident i ON i.id = w.incident_id WHERE w.occurred_at >= '$since' ORDER BY w.occurred_at;
SQL
kubectl --context kind-defenseloop -n shop get networkpolicy ledger-ingress -o jsonpath='{.spec}' >"$out/ledger-ingress.json"
echo "$out"
