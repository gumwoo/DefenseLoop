-- 요청의 토큰에 적힌 계정 번호와 앱의 응답 코드. 세는 방법은 docs/design/account-access-incident.md에 있다.
ALTER TABLE waf_event
    -- 계정 번호를 비밀 키로 해시한 값(HMAC-SHA256). 사건으로 묶을 때 비운다. 남기면 계정마다 무엇을 봤는지 쌓인다.
    ADD COLUMN account_hmac    TEXT CHECK (account_hmac ~ '^[0-9a-f]{64}$'),
    -- Coraza 로그에만 있다. AWS WAF 로그에는 앱의 응답이 없다.
    ADD COLUMN response_status SMALLINT CHECK (response_status BETWEEN 200 AND 599);

GRANT INSERT (account_hmac, response_status) ON waf_event TO defenseloop_log_collector, defenseloop_waf_executor;
GRANT UPDATE (account_hmac) ON waf_event TO defenseloop_log_collector;
