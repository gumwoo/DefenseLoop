-- 요청 세트(waf/requests)를 WAF로 한 번 보낸 것. 대응마다 정책을 바꾸기 전과 켜진 뒤에 한 번씩 보내 견준다(docs/design/reverification.md).
CREATE TABLE replay
(
    id                 UUID PRIMARY KEY     DEFAULT gen_random_uuid(),
    policy_revision_id UUID        NOT NULL REFERENCES policy_revision (id), -- 보낼 때의 정책
    request_set_sha256 TEXT        NOT NULL CHECK (request_set_sha256 ~ '^[0-9a-f]{64}$'), -- manifest.json의 해시
    started_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX replay_policy_revision_idx ON replay (policy_revision_id);

-- 보낼 요청. 보내기 전에 넣고, 다 보낸 뒤 status와 duration_ms를 채운다. WAF가 어떻게 했는지는 waf_event에서 시험 ID로 찾는다.
CREATE TABLE replay_request
(
    replay_id   UUID    NOT NULL REFERENCES replay (id),
    request_id  TEXT    NOT NULL, -- 세트 안의 시험 ID(attack-0001)
    test_id     TEXT    NOT NULL UNIQUE, -- 보낸 시험 ID(<새 UUID>-<request_id>). 이 요청을 보내기 전에는 밖에서 알 수 없어, 남이 결과를 꾸미지 못한다
    attack      BOOLEAN NOT NULL,
    status      INTEGER, -- 받은 응답 상태 코드. 응답을 받지 못했으면 NULL. 판정에는 쓰지 않는다
    duration_ms INTEGER CHECK (duration_ms >= 0), -- 보내지 않았으면 NULL
    PRIMARY KEY (replay_id, request_id)
);
