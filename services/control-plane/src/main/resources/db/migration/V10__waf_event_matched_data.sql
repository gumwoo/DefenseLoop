-- 규칙에 걸린 요청 값: [{"ruleId", "text"}]. 요청을 끝낸 규칙의 값도 넣는다. 요청을 보낸 쪽이 쓴 문자열이다(docs/design/waf-log-ingest.md).
ALTER TABLE waf_event ADD COLUMN matched_data JSONB NOT NULL DEFAULT '[]';
