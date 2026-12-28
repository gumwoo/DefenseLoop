-- 대량 조회로 만든 사건. 세는 방법과 기준값의 근거는 docs/design/lookup-incident.md에 있다.

-- 조회를 세는 API(policies/lookup-endpoints.yaml)로 온 요청이면 묶을 때 뽑아 적는다. 이 마이그레이션 전에 묶은 요청은 거슬러 세지 않는다.
ALTER TABLE waf_event
    ADD COLUMN lookup_api          TEXT,        -- 설정에 적은 API ID
    ADD COLUMN lookup_client       TEXT,        -- 요청을 보낸 IP. IPv6는 /64로 줄인다
    ADD COLUMN lookup_value_sha256 TEXT CHECK (lookup_value_sha256 ~ '^[0-9a-f]{64}$'), -- 길이를 맞추려는 것이다. 값을 숨기지는 못한다
    ADD COLUMN lookup_pending      BOOLEAN,     -- 아직 세지 않았으면 true, 셌으면 false
    ADD CONSTRAINT waf_event_lookup_is_whole
        CHECK (num_nonnulls(lookup_api, lookup_client, lookup_value_sha256) IN (0, 3)),
    ADD CONSTRAINT waf_event_pending_is_lookup CHECK ((lookup_pending IS NULL) = (lookup_api IS NULL));
-- 조건을 열 하나로 둔다. "조회이고 센 시각이 없음"처럼 열 둘로 두면 PostgreSQL이 남은 행의 수를 크게 어림해, 이 인덱스를 두고 테이블 전체를 읽는다.
CREATE INDEX waf_event_lookup_pending_idx ON waf_event (source, id) WHERE lookup_pending;

-- 센 요청. IP 하나가 같은 값을 1분 안에 여러 번 조회해도 한 줄이다. waf_event를 바로 세면 같은 요청을 되풀이해 보내는 것만으로 읽는 양이 끝없이 늘어, 세는 일이 시간 제한에 걸려 멈춘다.
CREATE TABLE lookup_minute
(
    source        TEXT        NOT NULL CHECK (source IN ('CORAZA_AUDIT_JSON', 'AWS_WAF')),
    api           TEXT        NOT NULL,
    client        TEXT        NOT NULL,
    value_sha256  TEXT        NOT NULL,
    minute        TIMESTAMPTZ NOT NULL,
    first_at      TIMESTAMPTZ NOT NULL,
    last_at       TIMESTAMPTZ NOT NULL,
    request_count BIGINT      NOT NULL CHECK (request_count > 0),
    PRIMARY KEY (source, api, client, value_sha256, minute),
    CHECK (minute <= first_at AND first_at <= last_at AND last_at < minute + INTERVAL '1 minute')
);
CREATE INDEX lookup_minute_window_idx ON lookup_minute (source, api, client, minute);

-- API마다 열린 사건은 하나다.
CREATE TABLE lookup_incident
(
    incident_id UUID PRIMARY KEY REFERENCES incident (id),
    source      TEXT NOT NULL CHECK (source IN ('CORAZA_AUDIT_JSON', 'AWS_WAF')),
    api         TEXT NOT NULL
);
CREATE INDEX lookup_incident_api_idx ON lookup_incident (source, api);

-- 기준을 넘은 IP. 넘지 않은 IP는 적지 않는다. 사건이 열려 있는 동안 수를 고친다.
CREATE TABLE lookup_incident_client
(
    incident_id   UUID        NOT NULL REFERENCES lookup_incident (incident_id),
    client        TEXT        NOT NULL,
    exceeded_at   TIMESTAMPTZ NOT NULL,                              -- 기준을 처음 넘긴 요청의 시각
    limit_seconds INTEGER     NOT NULL CHECK (limit_seconds > 0),    -- 넘은 기준의 시간
    limit_values  INTEGER     NOT NULL CHECK (limit_values > 0),     -- 넘은 기준의 가짓수
    counted_after TIMESTAMPTZ NOT NULL,                              -- 이 뒤의 요청을 센다
    last_at       TIMESTAMPTZ NOT NULL,
    request_count BIGINT      NOT NULL,
    value_count   BIGINT      NOT NULL CHECK (value_count > 0),      -- 서로 다른 값의 수
    PRIMARY KEY (incident_id, client),
    CHECK (request_count >= value_count),
    CHECK (counted_after < exceeded_at AND exceeded_at <= last_at)
);

-- 로그 수집기가 세고 사건을 만든다. 콘솔에는 기준을 넘은 IP를 보여 준다.
GRANT UPDATE (lookup_api, lookup_client, lookup_value_sha256, lookup_pending) ON waf_event
    TO defenseloop_log_collector;
GRANT SELECT, INSERT ON lookup_minute, lookup_incident, lookup_incident_client TO defenseloop_log_collector;
GRANT UPDATE (first_at, last_at, request_count) ON lookup_minute TO defenseloop_log_collector;
GRANT UPDATE (last_at, request_count, value_count) ON lookup_incident_client TO defenseloop_log_collector;
GRANT SELECT ON lookup_incident_client TO defenseloop_control_plane;

CREATE POLICY evidence_of_lookups ON evidence TO defenseloop_log_collector
    USING (source = 'LOOKUP') WITH CHECK (source = 'LOOKUP' AND id LIKE 'ev-lookup-%');
