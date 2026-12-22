-- WAF 로그 근거가 가리키는 이벤트. 사건의 요청에 어느 규칙이 걸렸는지 여기서 찾는다(docs/design/rule-planning.md).
ALTER TABLE evidence
    ADD COLUMN waf_event_id BIGINT REFERENCES waf_event (id),
    ADD CONSTRAINT evidence_waf_event_is_waf_log CHECK (waf_event_id IS NULL OR source = 'WAF_LOG');

-- 사건의 요청에 걸렸지만 정상 요청에도 걸려 차단하지 않기로 한 규칙. 승인하는 사람이 왜 빠졌는지 볼 수 있게 남긴다.
ALTER TABLE policy_change
    ADD COLUMN kept_rule_ids TEXT[] NOT NULL DEFAULT '{}'
        CONSTRAINT policy_change_kept_rule_ids_check CHECK (array_position(kept_rule_ids, NULL) IS NULL),
    -- 사건의 요청 가운데 규칙을 바꿔도 계속 통과하는 것의 수. 승인하면 모두 막힌다고 읽지 않게 화면에 보여 준다.
    ADD COLUMN uncovered_requests INTEGER NOT NULL DEFAULT 0
        CONSTRAINT policy_change_uncovered_requests_check CHECK (uncovered_requests >= 0);
