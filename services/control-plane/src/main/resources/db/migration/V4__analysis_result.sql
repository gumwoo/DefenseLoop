-- 받은 분석 결과. 모델이 쓴 신뢰하지 않는 값이고, 검증한 글자 그대로 남긴다.
-- raw는 JSONB가 아니라 TEXT다. JSONB는 같은 키 가운데 뒤의 값만 남기고, \u0000이 든 값은 저장에 실패한다.
CREATE TABLE analysis_result
(
    id              UUID PRIMARY KEY     DEFAULT gen_random_uuid(), -- 승인 API의 대응안 ID
    incident_id     UUID        NOT NULL REFERENCES incident (id),
    raw             TEXT        NOT NULL, -- 계약에 맞지 않는 결과도 남기므로 JSON이 아닐 수 있다.
    target_asset_id TEXT REFERENCES asset (id), -- 검증할 때 사건의 대상 자산. 무엇을 승인했는지 나중에도 알 수 있게 남긴다.
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, incident_id) -- 아래 복합 외래 키용
);
CREATE INDEX analysis_result_incident_idx ON analysis_result (incident_id, received_at);
CREATE TRIGGER analysis_result_append_only
    BEFORE UPDATE OR DELETE
    ON analysis_result
    FOR EACH ROW
EXECUTE FUNCTION reject_modification();
CREATE TRIGGER analysis_result_no_truncate
    BEFORE TRUNCATE
    ON analysis_result
    FOR EACH STATEMENT
EXECUTE FUNCTION reject_modification();

-- 가장 최근에 받은 분석 결과. 승인은 이 값이 가리키는 결과에만 할 수 있다.
-- 복합 외래 키라 다른 사건의 분석 결과를 가리킬 수 없다.
ALTER TABLE incident
    ADD COLUMN analysis_result_id UUID UNIQUE,
    ADD CONSTRAINT incident_analysis_result_fk
        FOREIGN KEY (analysis_result_id, id) REFERENCES analysis_result (id, incident_id);
