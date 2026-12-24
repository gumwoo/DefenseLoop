-- 역할마다 쓰는 DB 계정과 권한. 어느 역할이 무엇을 하는지는 docs/design/process-roles.md에 있다.
-- 계정만 만들고 로그인은 막아 둔다(NOLOGIN). 로그인과 비밀번호는 저장소 밖에서 준다. 계정은 DB가 아니라 서버에 속해서 이미 있을 수 있다.
-- 마이그레이션을 돌리는 계정이 테이블의 소유자다. 소유자는 아래 권한과 행 정책에 걸리지 않으므로 앱을 띄우는 데 쓰지 않는다.
DO
$$
DECLARE
    account TEXT;
BEGIN
    FOREACH account IN ARRAY ARRAY [
        'defenseloop_control_plane', 'defenseloop_log_collector', 'defenseloop_waf_executor',
        'defenseloop_agent', 'defenseloop_knowledge_indexer', 'defenseloop_vulnerability_collector']
        LOOP
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = account) THEN
                EXECUTE format('CREATE ROLE %I NOLOGIN', account);
            ELSIF EXISTS (SELECT FROM pg_roles WHERE rolname = account
                              AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
                OR EXISTS (SELECT FROM pg_auth_members WHERE member = account::regrole)
                -- 이 DB에서 이미 받은 권한이나 소유한 것
                OR EXISTS (SELECT FROM pg_shdepend JOIN pg_database ON pg_database.oid = dbid
                           WHERE datname = current_database() AND refobjid = account::regrole) THEN
                RAISE EXCEPTION '% already exists with more rights than this migration gives', account;
            END IF;
        END LOOP;
END;
$$;

-- 감사 로그는 넣기만 한다. 고치거나 지우는 권한은 어느 계정에도 주지 않는다.
-- 번호와 시각은 DB만 적는다. 번호까지 넣을 수 있으면, 앞으로 쓸 번호를 미리 채워 다른 역할의 기록과 사건 전이를 막을 수 있다.
GRANT INSERT (actor, action, subject_type, subject_id, from_state, to_state, reason) ON audit_log
    TO defenseloop_control_plane, defenseloop_log_collector, defenseloop_waf_executor;
-- actor는 앱이 적는 값이라, 뚫린 역할이 사람이 승인한 것처럼 꾸밀 수 있다. 쓴 계정을 DB가 적어 가려낼 수 있게 한다.
-- 이 마이그레이션 전에 있던 행에는 마이그레이션을 돌린 계정이 들어간다.
ALTER TABLE audit_log
    ADD COLUMN db_account TEXT NOT NULL DEFAULT current_user;

-- control-plane: 콘솔 API, 승인, 분석, 작업 등록
GRANT SELECT ON incident, analysis_result, evidence, incident_evidence, job, audit_log, policy_change
    TO defenseloop_control_plane;
GRANT SELECT (id, kind, name) ON asset TO defenseloop_control_plane; -- external_ref(ARN 등)는 쓰지 않는다
GRANT UPDATE (state, state_changed_at, updated_at, analysis_result_id) ON incident TO defenseloop_control_plane;
GRANT INSERT ON analysis_result, incident_evidence, job, model_call TO defenseloop_control_plane;
GRANT UPDATE (state, attempt, lease_owner, lease_expires_at, last_error, updated_at) ON job
    TO defenseloop_control_plane;

-- 로그 수집기: 로그를 저장하고 사건으로 묶는다
GRANT SELECT ON incident, waf_event, waf_log_read, waf_incident, evidence TO defenseloop_log_collector;
GRANT SELECT (id) ON asset TO defenseloop_log_collector;
GRANT SELECT (test_id) ON replay_request TO defenseloop_log_collector; -- 재검증 요청은 사건으로 만들지 않는다
GRANT INSERT ON incident, waf_log_read, waf_incident, evidence, incident_evidence TO defenseloop_log_collector;
GRANT UPDATE (state, state_changed_at, updated_at) ON incident TO defenseloop_log_collector;
GRANT UPDATE (grouped_at, incident_id) ON waf_event TO defenseloop_log_collector;
GRANT UPDATE (started_at, read_until) ON waf_log_read TO defenseloop_log_collector;
GRANT UPDATE (request_count, attached_count) ON waf_incident TO defenseloop_log_collector;

-- WAF 실행기: 바꿀 규칙 정하기, 적용, 재검증, 되돌리기
GRANT SELECT ON incident, analysis_result, evidence, incident_evidence, job, waf_event, policy_change, policy_revision,
    policy_write_intent, replay, replay_request TO defenseloop_waf_executor;
GRANT INSERT ON analysis_result, job, policy_change, policy_revision, policy_write_intent, replay, replay_request
    TO defenseloop_waf_executor;
GRANT UPDATE (state, state_changed_at, updated_at, analysis_result_id) ON incident TO defenseloop_waf_executor;
GRANT UPDATE (state, attempt, lease_owner, lease_expires_at, last_error, updated_at) ON job
    TO defenseloop_waf_executor;
GRANT UPDATE (status, duration_ms) ON replay_request TO defenseloop_waf_executor;

-- WAF 로그는 로그 수집기와 실행기가 함께 넣는다. 감사 로그처럼 번호는 DB만 적는다.
GRANT INSERT (source, source_event_id, occurred_at, test_id, action, terminating_rule_id, terminating_rule_type,
    terminating_group_rule_id, matched_rules, matched_data, rate_based_rules, labels, http_method, path, query,
    client_ip, web_acl_id) ON waf_event TO defenseloop_log_collector, defenseloop_waf_executor;

-- 에이전트: 근거 문서 읽기만
GRANT SELECT ON knowledge_chunk, evidence TO defenseloop_agent;

-- 근거 문서 색인
GRANT SELECT, INSERT ON knowledge_chunk TO defenseloop_knowledge_indexer;
GRANT UPDATE (document_version, keys, keywords, embedding, embedding_model, indexed_at, retired_at) ON knowledge_chunk
    TO defenseloop_knowledge_indexer;
GRANT SELECT, INSERT ON evidence TO defenseloop_knowledge_indexer;

-- 취약점 정보 수집
GRANT SELECT, INSERT ON evidence, cve_observation, collection_run TO defenseloop_vulnerability_collector;
GRANT UPDATE (confirmed_at, observed_until) ON cve_observation TO defenseloop_vulnerability_collector;
GRANT UPDATE (finished_at, outcome, published_at, record_count, added, changed, unchanged, outdated, failed, error)
    ON collection_run TO defenseloop_vulnerability_collector;

-- evidence에는 WAF 로그, 취약점 정보, 근거 문서가 함께 있다. 표 권한만으로는 에이전트가 다른 사건의 로그까지 읽으므로 행으로도 나눈다.
-- 넣을 때는 ID도 본다. 취약점 수집기가 ev-waf-<번호>를 먼저 차지하면 로그 수집기가 그 로그를 붙이지 못해 사건이 멈춘다.
ALTER TABLE evidence ENABLE ROW LEVEL SECURITY;
CREATE POLICY evidence_for_control_plane ON evidence FOR SELECT TO defenseloop_control_plane USING (true);
CREATE POLICY evidence_of_waf_logs ON evidence TO defenseloop_log_collector, defenseloop_waf_executor
    USING (source = 'WAF_LOG') WITH CHECK (source = 'WAF_LOG' AND id LIKE 'ev-waf-%');
CREATE POLICY evidence_of_documents ON evidence TO defenseloop_agent, defenseloop_knowledge_indexer
    USING (source = 'KNOWLEDGE') WITH CHECK (source = 'KNOWLEDGE' AND id LIKE 'ev-doc-%');
CREATE POLICY evidence_of_vulnerabilities ON evidence TO defenseloop_vulnerability_collector
    USING (source IN ('KEV', 'EPSS', 'CVELIST', 'NVD'))
    WITH CHECK (source IN ('KEV', 'EPSS', 'CVELIST', 'NVD') AND id LIKE 'ev-' || lower(source) || '-%');

-- 이벤트 기록(Spring Modulith). 지금은 넣는 코드가 없지만, 앱을 끌 때 끝나지 않은 이벤트가 있는지 라이브러리가 이 표를 읽는다.
GRANT SELECT ON event_publication
    TO defenseloop_control_plane, defenseloop_log_collector, defenseloop_waf_executor,
        defenseloop_vulnerability_collector;

-- 역할을 나눠 띄운 앱은 스키마를 바꾸지 않고, 자기가 아는 버전인지 확인만 한다.
-- 이 표는 Flyway가 만든다. Flyway 없이 이 파일들을 적용하는 시험(services/agent/tests/postgres.py)에는 없다.
DO
$$
BEGIN
    IF to_regclass('flyway_schema_history') IS NOT NULL THEN
        GRANT SELECT ON flyway_schema_history
            TO defenseloop_control_plane, defenseloop_log_collector, defenseloop_waf_executor,
                defenseloop_vulnerability_collector;
    END IF;
END;
$$;
