-- WAF 로그로 만든 사건. 묶는 기준은 docs/design/waf-incident.md에 있다.

ALTER TABLE waf_event
    ADD COLUMN grouped_at TIMESTAMPTZ,                        -- 어느 사건의 요청인지 정한 시각. NULL이면 아직 보지 않았다
    ADD COLUMN incident_id UUID REFERENCES incident (id),     -- 이 요청을 센 사건. 봤는데 NULL이면 사건으로 만들지 않는 요청이다
    ADD CONSTRAINT waf_event_incident_is_grouped CHECK (incident_id IS NULL OR grouped_at IS NOT NULL);
CREATE INDEX waf_event_ungrouped_idx ON waf_event (source, occurred_at, id) WHERE grouped_at IS NULL;
CREATE INDEX waf_event_incident_idx ON waf_event (incident_id) WHERE incident_id IS NOT NULL;

-- 사건을 만들려고 WAF마다 로그를 어디까지 읽었는지. 재검증도 waf_event에 저장하므로 저장된 마지막 이벤트로는 알 수 없다.
CREATE TABLE waf_log_read
(
    asset_id   TEXT PRIMARY KEY,
    started_at TIMESTAMPTZ NOT NULL, -- 처음 읽기 시작한 시각. 이보다 앞선 로그는 읽지 않는다
    read_until TIMESTAMPTZ NOT NULL
);

-- 사건마다 무엇으로 묶었는지와 요청 수. WAF 로그로 만든 사건에만 있다.
CREATE TABLE waf_incident
(
    incident_id      UUID PRIMARY KEY REFERENCES incident (id),
    source           TEXT    NOT NULL CHECK (source IN ('CORAZA_AUDIT_JSON', 'AWS_WAF')),
    http_method      TEXT,                              -- 여러 경로를 모은 사건이면 NULL
    path_pattern     TEXT,                              -- 숫자만 있는 조각을 {n}으로 바꾼 경로. 여러 경로를 모은 사건이면 NULL
    blocked          BOOLEAN NOT NULL,                  -- WAF가 요청을 통과시키지 않았으면 true
    rule_ids         TEXT[]  NOT NULL CHECK (cardinality(rule_ids) > 0), -- 걸린 탐지 규칙. 오름차순
    request_count    INTEGER NOT NULL DEFAULT 0,        -- 이 사건의 요청 전체
    attached_count   INTEGER NOT NULL DEFAULT 0 CHECK (attached_count >= 0), -- 그 가운데 근거로 붙인 요청
    unattached_count INTEGER NOT NULL GENERATED ALWAYS AS (request_count - attached_count) STORED,
    CHECK (request_count >= attached_count),
    CHECK ((http_method IS NULL) = (path_pattern IS NULL))
);
