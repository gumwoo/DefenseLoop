-- 미뤄 둔 작업. 이 시각이 지난 READY 작업만 청구한다(docs/design/job-queue.md).
ALTER TABLE job
    ADD COLUMN run_after TIMESTAMPTZ NOT NULL DEFAULT now();

-- 대응안을 적용할 때 WAF 정책에서 바꿀 것. 모델이 쓴 값이 아니라 control-plane이 정한 값이다(docs/design/waf-adapter.md).
-- 승인한 뒤에 바뀌면 승인한 것과 다른 정책을 쓰게 되므로 고치거나 지울 수 없다.
CREATE TABLE policy_change
(
    analysis_result_id UUID PRIMARY KEY REFERENCES analysis_result (id), -- 대응안 ID
    asset_id           TEXT        NOT NULL REFERENCES asset (id), -- 이 변경분을 정한 WAF. 적용할 때 사건의 대상과 다르면 쓰지 않는다
    rule_action        TEXT        NOT NULL CHECK (rule_action IN ('BLOCK', 'COUNT')),
    rule_ids           TEXT[]      NOT NULL CHECK (cardinality(rule_ids) > 0 AND array_position(rule_ids, NULL) IS NULL),
    base_sha256        TEXT        NOT NULL CHECK (base_sha256 ~ '^[0-9a-f]{64}$'), -- 이 변경분을 정할 때의 정책 사양. 적용할 때 다르면 쓰지 않는다
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TRIGGER policy_change_append_only
    BEFORE UPDATE OR DELETE
    ON policy_change
    FOR EACH ROW
EXECUTE FUNCTION reject_modification();
CREATE TRIGGER policy_change_no_truncate
    BEFORE TRUNCATE
    ON policy_change
    FOR EACH STATEMENT
EXECUTE FUNCTION reject_modification();
