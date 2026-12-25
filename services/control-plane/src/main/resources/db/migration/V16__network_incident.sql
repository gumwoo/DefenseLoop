-- 서비스 사이 통신을 시험한 결과와 그것으로 만든 사건. 규칙은 docs/design/network-incident.md에 있다.

-- 매트릭스 전체를 한 번 시험한 것. 탐지에서는 지난번과 결과가 다르거나 사건을 만들었을 때만 남긴다.
CREATE TABLE connectivity_run
(
    id            UUID PRIMARY KEY,
    asset_id      TEXT        NOT NULL, -- 시험한 네임스페이스. 등록된 자산이 아닐 수도 있다
    matrix_sha256 TEXT        NOT NULL CHECK (matrix_sha256 ~ '^[0-9a-f]{64}$'),
    started_at    TIMESTAMPTZ NOT NULL,
    finished_at   TIMESTAMPTZ NOT NULL,
    CHECK (finished_at >= started_at)
);

CREATE TABLE connectivity_check
(
    run_id      UUID    NOT NULL REFERENCES connectivity_run (id),
    name        TEXT    NOT NULL, -- 매트릭스의 시험 이름
    source      TEXT    NOT NULL,
    destination TEXT    NOT NULL,
    port        INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    allowed     BOOLEAN NOT NULL, -- 매트릭스가 허용한 통신인지
    result      TEXT    NOT NULL CHECK (result IN ('OPEN', 'BLOCKED', 'UNKNOWN')),
    attempts    TEXT[]  NOT NULL, -- 연결할 때마다 어떻게 끝났는지. 프로브가 답하지 않았으면 비어 있다
    PRIMARY KEY (run_id, name)
);

-- 연결 시험으로 만든 사건. 고칠 정책이 목적지마다 하나라 사건도 목적지마다 하나다.
CREATE TABLE network_incident
(
    incident_id UUID PRIMARY KEY REFERENCES incident (id),
    asset_id    TEXT NOT NULL,
    destination TEXT NOT NULL,
    run_id      UUID NOT NULL REFERENCES connectivity_run (id) -- 위반을 확인한 시험
);

-- 로그 수집기가 시험하고 사건을 만든다. 시험 결과를 다시 읽지는 않는다.
GRANT INSERT ON connectivity_run, connectivity_check, network_incident TO defenseloop_log_collector;
GRANT SELECT ON network_incident TO defenseloop_log_collector;

CREATE POLICY evidence_of_connectivity ON evidence TO defenseloop_log_collector
    USING (source = 'CONNECTIVITY') WITH CHECK (source = 'CONNECTIVITY' AND id LIKE 'ev-net-%');
