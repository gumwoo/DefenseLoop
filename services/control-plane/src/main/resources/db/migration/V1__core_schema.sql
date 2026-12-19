-- 스키마 v1: 자산, 사건, 근거, 정책 버전, 작업 큐, 감사 로그, outbox.
-- 사건 상태와 전이 규칙의 기준은 incident.IncidentState이고, 설명은 docs/design/incident-state-machine.md에 있다.

-- 수정·삭제를 막는 테이블(감사 로그, 정책 스냅샷)에 거는 트리거 함수.
-- 애플리케이션 버그로 기록이 바뀌는 것을 막는다. DB 소유자 권한으로 트리거를 지우는 것까지 막지는 못한다.
CREATE FUNCTION reject_modification() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;

CREATE TABLE asset
(
    id           TEXT PRIMARY KEY, -- 예: asset-juice-shop. 분석 결과의 impactScope가 이 ID를 쓴다.
    kind         TEXT        NOT NULL, -- WEB_APP, WAF_WEB_ACL, DATABASE, K8S_NAMESPACE 등
    name         TEXT        NOT NULL,
    environment  TEXT        NOT NULL CHECK (environment IN ('LOCAL', 'AWS')),
    external_ref TEXT, -- ARN, 네임스페이스 등. AWS 계정 ID가 들어가므로 시드 데이터로 커밋하지 않는다.
    attributes   JSONB       NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE incident
(
    id               UUID PRIMARY KEY     DEFAULT gen_random_uuid(),
    dedup_key        TEXT        NOT NULL UNIQUE, -- 같은 탐지가 다시 들어와도 사건은 하나
    title            TEXT        NOT NULL,
    state            TEXT        NOT NULL DEFAULT 'DETECTED',
    state_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    risk_level       TEXT CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    source_asset_id  TEXT REFERENCES asset (id), -- 탐지된 자산
    target_asset_id  TEXT REFERENCES asset (id), -- 대응을 적용할 자산(PROPOSED부터 채운다)
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT incident_state_known CHECK (state IN (
        'DETECTED', 'TRIAGED', 'PROPOSED', 'VALIDATED', 'APPROVED', 'APPLYING',
        'VERIFYING', 'RESOLVED', 'ROLLING_BACK', 'ROLLED_BACK', 'MANUAL_REQUIRED')),
    -- 변경 구간에서는 대상이 있어야 한다. NULL이면 아래 잠금 인덱스를 빠져나간다.
    CONSTRAINT incident_changing_has_target CHECK (
        state NOT IN ('APPLYING', 'VERIFYING', 'ROLLING_BACK') OR target_asset_id IS NOT NULL)
);

-- 리소스 단위 잠금: 같은 대상 자산을 바꾸는 중인 사건은 하나뿐이다.
-- APPROVED → APPLYING 전이가 이 인덱스에 걸리면 다른 사건이 그 자산을 바꾸는 중이므로 APPROVED에 머문다.
CREATE UNIQUE INDEX incident_one_change_per_target ON incident (target_asset_id)
    WHERE state IN ('APPLYING', 'VERIFYING', 'ROLLING_BACK');
CREATE INDEX incident_state_idx ON incident (state);

CREATE TABLE evidence
(
    id               TEXT PRIMARY KEY, -- 예: ev-kev-CVE-2021-44228. 분석 결과의 evidenceIds가 이 ID를 인용한다.
    source           TEXT        NOT NULL, -- KEV, EPSS, CVELIST, NVD, WAF_LOG, ASSET, SBOM 등
    source_ref       TEXT        NOT NULL, -- 원문 URL, 로그 ID, 문서 버전
    content          TEXT        NOT NULL,
    content_sha256   TEXT        NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    collected_at     TIMESTAMPTZ NOT NULL,
    snapshot_version TEXT, -- RAG 스냅샷 버전
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 사건 분석에 제공한 근거. 검증기는 분석 결과의 근거 ID가 이 목록 안에 있는지 본다.
CREATE TABLE incident_evidence
(
    incident_id UUID        NOT NULL REFERENCES incident (id),
    evidence_id TEXT        NOT NULL REFERENCES evidence (id),
    attached_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (incident_id, evidence_id)
);

-- 정책 사양 스냅샷. 롤백은 BEFORE_CHANGE 스냅샷으로 되돌리고, 해시로 다른 변경이 끼어들었는지 판단한다.
-- spec은 JSONB라 키 순서·공백이 정규화되므로 해시는 애플리케이션이 정규화한 원문으로 계산한다.
CREATE TABLE policy_revision
(
    id          UUID PRIMARY KEY     DEFAULT gen_random_uuid(),
    asset_id    TEXT        NOT NULL REFERENCES asset (id),
    incident_id UUID REFERENCES incident (id),
    kind        TEXT        NOT NULL CHECK (kind IN ('OBSERVED', 'BEFORE_CHANGE', 'APPLIED', 'ROLLED_BACK')),
    spec        JSONB       NOT NULL,
    spec_sha256 TEXT        NOT NULL CHECK (spec_sha256 ~ '^[0-9a-f]{64}$'),
    lock_token  TEXT, -- AWS WAF LockToken(조회 시) 또는 NextLockToken(적용 후)
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX policy_revision_asset_idx ON policy_revision (asset_id, created_at DESC);
CREATE TRIGGER policy_revision_append_only
    BEFORE UPDATE OR DELETE
    ON policy_revision
    FOR EACH ROW
EXECUTE FUNCTION reject_modification();
CREATE TRIGGER policy_revision_no_truncate
    BEFORE TRUNCATE
    ON policy_revision
    FOR EACH STATEMENT
EXECUTE FUNCTION reject_modification();

-- 작업 큐. 청구는 SELECT … FOR UPDATE SKIP LOCKED로 READY 작업과 lease가 지난 RUNNING 작업을 가져온다.
-- 청구할 때 attempt를 1 올리고, 완료·연장은 lease_owner와 attempt가 같을 때만 반영한다(fencing).
CREATE TABLE job
(
    id               UUID PRIMARY KEY     DEFAULT gen_random_uuid(),
    kind             TEXT        NOT NULL, -- ANALYZE, APPLY, VERIFY, ROLLBACK, COLLECT 등
    state            TEXT        NOT NULL DEFAULT 'READY' CHECK (state IN ('READY', 'RUNNING', 'SUCCEEDED', 'FAILED')),
    incident_id      UUID REFERENCES incident (id),
    idempotency_key  TEXT UNIQUE,
    payload          JSONB       NOT NULL DEFAULT '{}',
    attempt          INT         NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    max_attempts     INT         NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
    lease_owner      TEXT,
    lease_expires_at TIMESTAMPTZ,
    last_error       TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT job_attempt_within_max CHECK (attempt <= max_attempts),
    CONSTRAINT job_running_has_lease CHECK (
        state <> 'RUNNING' OR (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL))
);
CREATE INDEX job_ready_idx ON job (created_at) WHERE state = 'READY';
CREATE INDEX job_lease_idx ON job (lease_expires_at) WHERE state = 'RUNNING';

-- 감사 로그: 누가 어떤 근거와 권한으로 무엇을 바꿨는지. 상태 전이는 모두 여기 남긴다.
CREATE TABLE audit_log
(
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor        TEXT        NOT NULL, -- 사용자 ID 또는 system:<컴포넌트>
    action       TEXT        NOT NULL, -- INCIDENT_TRANSITION, PLAN_APPROVED 등
    subject_type TEXT        NOT NULL, -- incident, job, policy_revision 등
    subject_id   TEXT        NOT NULL,
    from_state   TEXT,
    to_state     TEXT,
    reason       TEXT,
    details      JSONB       NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_subject_idx ON audit_log (subject_type, subject_id, occurred_at);
CREATE TRIGGER audit_log_append_only
    BEFORE UPDATE OR DELETE
    ON audit_log
    FOR EACH ROW
EXECUTE FUNCTION reject_modification();
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE
    ON audit_log
    FOR EACH STATEMENT
EXECUTE FUNCTION reject_modification();

-- outbox: Spring Modulith 이벤트 발행 기록.
-- spring-modulith-events-jdbc 2.2.0의 schemas/v2/schema-postgresql.sql을 그대로 옮겼다.
-- Modulith는 이 테이블을 자동으로 만들지 않는다(schema-initialization 기본값 false).
CREATE TABLE IF NOT EXISTS event_publication
(
  id                     UUID NOT NULL,
  listener_id            TEXT NOT NULL,
  event_type             TEXT NOT NULL,
  serialized_event       TEXT NOT NULL,
  publication_date       TIMESTAMP WITH TIME ZONE NOT NULL,
  completion_date        TIMESTAMP WITH TIME ZONE,
  status                 TEXT,
  completion_attempts    INT,
  last_resubmission_date TIMESTAMP WITH TIME ZONE,
  PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS event_publication_serialized_event_hash_idx ON event_publication USING hash(serialized_event);
CREATE INDEX IF NOT EXISTS event_publication_by_completion_date_idx ON event_publication (completion_date);
