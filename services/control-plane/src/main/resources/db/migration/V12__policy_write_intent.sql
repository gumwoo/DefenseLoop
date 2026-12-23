-- WAF 정책을 쓰기 직전에 남기는 의도. 쓴 결과를 모르게 되면 지금 정책의 해시와 비교해 반영됐는지 가린다(docs/design/job-recovery.md).
CREATE TABLE policy_write_intent
(
    idempotency_key TEXT PRIMARY KEY, -- apply:<대응안 ID> 또는 rollback:<대응안 ID>. 대응안 하나는 정책을 한 번만 바꾸고 한 번만 되돌린다
    incident_id     UUID        NOT NULL REFERENCES incident (id),
    asset_id        TEXT        NOT NULL REFERENCES asset (id),
    from_sha256     TEXT        NOT NULL CHECK (from_sha256 ~ '^[0-9a-f]{64}$'), -- 쓰기 전 정책 사양
    to_sha256       TEXT        NOT NULL CHECK (to_sha256 ~ '^[0-9a-f]{64}$'), -- 쓰려는 정책 사양
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TRIGGER policy_write_intent_append_only
    BEFORE UPDATE OR DELETE
    ON policy_write_intent
    FOR EACH ROW
EXECUTE FUNCTION reject_modification();
CREATE TRIGGER policy_write_intent_no_truncate
    BEFORE TRUNCATE
    ON policy_write_intent
    FOR EACH STATEMENT
EXECUTE FUNCTION reject_modification();
