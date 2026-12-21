-- WAF 로그(Coraza 감사 로그, AWS WAF 로그)를 정규화한 이벤트. 필드 대응은 docs/design/waf-log-ingest.md에 있다.
-- path, query, client_ip, test_id는 요청을 보낸 쪽이 쓴 값이다.
CREATE TABLE waf_event
(
    id                        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source                    TEXT        NOT NULL CHECK (source IN ('CORAZA_AUDIT_JSON', 'AWS_WAF')),
    source_event_id           TEXT        NOT NULL, -- Coraza 트랜잭션 ID, AWS는 기록 줄의 SHA-256(requestId는 중복 판정에 믿을 수 없다)
    occurred_at               TIMESTAMPTZ NOT NULL,
    test_id                   TEXT,                 -- X-DefenseLoop-Test-Id 헤더(형식이 맞을 때만). 시험 요청과 로그를 잇는다. 유니크가 아니다
    action                    TEXT        NOT NULL, -- ALLOW, BLOCK, CAPTCHA, CHALLENGE
    terminating_rule_id       TEXT,
    terminating_rule_type     TEXT,                 -- AWS만: REGULAR, GROUP, MANAGED_RULE_GROUP, RATE_BASED
    terminating_group_rule_id TEXT,                 -- 규칙 그룹이 요청을 끝냈을 때 그룹 안에서 끝낸 규칙
    matched_rules             JSONB       NOT NULL DEFAULT '[]', -- 요청을 끝내지 않고 걸린 규칙
    rate_based_rules          JSONB       NOT NULL DEFAULT '[]', -- AWS가 평가한 속도 기반 규칙. 걸린 규칙만이 아니다
    labels                    JSONB       NOT NULL DEFAULT '[]',
    http_method               TEXT,
    path                      TEXT,
    query                     TEXT,
    client_ip                 TEXT,
    web_acl_id                TEXT,                 -- AWS webaclId. ARN이면 계정 ID가 들어가므로 시드 데이터로 커밋하지 않는다
    ingested_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, source_event_id)
);

-- 3단계 판정기가 시험 ID로 로그를 찾는다.
CREATE INDEX waf_event_test_id_idx ON waf_event (test_id) WHERE test_id IS NOT NULL;
