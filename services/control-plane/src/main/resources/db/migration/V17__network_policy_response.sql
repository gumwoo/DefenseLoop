-- 네트워크 정책을 고치는 대응과 그 실행기의 계정. 규칙은 docs/design/network-policy-response.md에 있다.

-- 대응안을 적용할 때 네트워크 정책에서 바꿀 것. policy_change(WAF)처럼 control-plane 코드가 정한 값이고, 승인한 뒤에 바뀌지 않는다.
CREATE TABLE network_policy_change
(
    analysis_result_id UUID PRIMARY KEY REFERENCES analysis_result (id), -- 대응안 ID
    asset_id           TEXT        NOT NULL REFERENCES asset (id), -- 이 변경분을 정한 네임스페이스
    policy_name        TEXT        NOT NULL,
    destination        TEXT        NOT NULL, -- 정책이 지키는 서비스
    port               INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    sources_before     TEXT[]      NOT NULL, -- 정할 때 정책이 허용하던 출발지. 라벨 하나로 고른 것이 아니면 셀렉터를 적는다
    sources_after      TEXT[]      NOT NULL CHECK (cardinality(sources_after) > 0 AND array_position(sources_after, NULL) IS NULL),
    base_sha256        TEXT        NOT NULL CHECK (base_sha256 ~ '^[0-9a-f]{64}$'), -- 정할 때의 정책. 적용할 때 다르면 쓰지 않는다
    matrix_sha256      TEXT        NOT NULL CHECK (matrix_sha256 ~ '^[0-9a-f]{64}$'), -- 정할 때의 매트릭스. 적용할 때 다르면 쓰지 않는다
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TRIGGER network_policy_change_append_only
    BEFORE UPDATE OR DELETE
    ON network_policy_change
    FOR EACH ROW
EXECUTE FUNCTION reject_modification();
CREATE TRIGGER network_policy_change_no_truncate
    BEFORE TRUNCATE
    ON network_policy_change
    FOR EACH STATEMENT
EXECUTE FUNCTION reject_modification();

-- 대응하면서 시험한 것이면 그때의 정책(replay와 같다). 탐지에서 시험한 것은 NULL이다.
ALTER TABLE connectivity_run
    ADD COLUMN policy_revision_id UUID REFERENCES policy_revision (id);

-- 새 실행기의 계정. 만드는 방법과 이미 있는 계정을 보는 이유는 V15와 같다.
DO
$$
DECLARE
    account CONSTANT TEXT := 'defenseloop_network_policy_executor';
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = account) THEN
        EXECUTE format('CREATE ROLE %I NOLOGIN', account);
    ELSIF EXISTS (SELECT FROM pg_auth_members WHERE member = account::regrole)
        OR EXISTS (SELECT FROM pg_shdepend JOIN pg_database ON pg_database.oid = dbid
                   WHERE datname = current_database() AND refobjid = account::regrole)
        OR EXISTS (SELECT FROM pg_roles WHERE rolname = account
                       AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)) THEN
        RAISE EXCEPTION '% already exists with more rights than this migration gives', account;
    END IF;
END;
$$;

-- 네트워크 정책 실행기: 바꿀 출발지 정하기, 적용, 재검증, 되돌리기. 근거와 WAF 로그는 읽지 못한다.
GRANT SELECT ON incident, analysis_result, job, network_incident, connectivity_run, connectivity_check,
    network_policy_change, policy_revision, policy_write_intent TO defenseloop_network_policy_executor;
GRANT INSERT ON analysis_result, job, connectivity_run, connectivity_check, network_policy_change, policy_revision,
    policy_write_intent TO defenseloop_network_policy_executor;
GRANT UPDATE (state, state_changed_at, updated_at, analysis_result_id) ON incident
    TO defenseloop_network_policy_executor;
GRANT UPDATE (state, attempt, lease_owner, lease_expires_at, last_error, updated_at) ON job
    TO defenseloop_network_policy_executor;
GRANT INSERT (actor, action, subject_type, subject_id, from_state, to_state, reason) ON audit_log
    TO defenseloop_network_policy_executor;
GRANT SELECT ON event_publication TO defenseloop_network_policy_executor;
DO
$$
BEGIN
    IF to_regclass('flyway_schema_history') IS NOT NULL THEN
        GRANT SELECT ON flyway_schema_history TO defenseloop_network_policy_executor;
    END IF;
END;
$$;

GRANT SELECT ON network_policy_change TO defenseloop_control_plane;

-- 실행기는 사건의 상태만 보고 적용한다. 행으로 나누지 않으면, 뚫린 실행기 하나가 승인받지 않은 사건을 APPROVED로 바꾸고 작업을 넣어 다른 실행기에게 적용하게 할 수 있다.
-- 넣을 때는 멱등 키도 본다. 다른 실행기의 키(apply:<대응안 ID>)를 먼저 차지하면 승인해도 작업이 들어가지 않는다.
ALTER TABLE job ENABLE ROW LEVEL SECURITY;
CREATE POLICY job_for_control_plane ON job TO defenseloop_control_plane USING (true);
CREATE POLICY job_of_waf_response ON job TO defenseloop_waf_executor
    USING (kind IN ('PLAN', 'APPLY', 'BASELINE', 'CHANGE_POLICY', 'CONFIRM_PROPAGATION', 'REVERIFY', 'ROLLBACK'))
    WITH CHECK (kind IN ('PLAN', 'APPLY', 'BASELINE', 'CHANGE_POLICY', 'CONFIRM_PROPAGATION', 'REVERIFY', 'ROLLBACK')
        AND (idempotency_key IS NULL OR starts_with(idempotency_key, lower(kind) || ':')));
CREATE POLICY job_of_network_policy_response ON job TO defenseloop_network_policy_executor
    USING (starts_with(kind, 'NETWORK_'))
    WITH CHECK (starts_with(kind, 'NETWORK_')
        AND (idempotency_key IS NULL OR starts_with(idempotency_key, lower(kind) || ':')));
