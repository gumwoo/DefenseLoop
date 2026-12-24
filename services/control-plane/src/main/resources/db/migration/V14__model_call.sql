-- 분석 에이전트를 부른 기록. 시도마다 한 줄이다(docs/design/analysis-agent.md). 워커가 도중에 죽었거나, 답을 받고도 반영하지 못해 되돌린 시도는 줄이 없다.
CREATE TABLE model_call
(
    job_id             UUID        NOT NULL REFERENCES job (id),
    attempt            INT         NOT NULL CHECK (attempt >= 1),
    incident_id        UUID        NOT NULL REFERENCES incident (id),
    outcome            TEXT        NOT NULL CHECK (outcome IN ('ANSWERED', 'NO_ANSWER', 'REFUSED')),
    reason             TEXT, -- 답을 받지 못한 이유 코드(contracts/analysis-failure.schema.json과 control-plane이 붙인 것)
    analysis_result_id UUID, -- 이 답으로 만든 분석 결과. 부르는 사이 사건이 옮겨졌으면 답을 받지 않아 비어 있다.
    model              TEXT,
    prompt_version     TEXT,
    knowledge_snapshot TEXT, -- 찾은 문서의 버전. 검색을 껐으면 비어 있다.
    finish_reason      TEXT, -- length면 답이 잘렸다.
    prompt_tokens      INT,
    completion_tokens  INT,
    seconds            DOUBLE PRECISION, -- 에이전트가 모델을 부른 시간
    recorded_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, attempt),
    FOREIGN KEY (analysis_result_id, incident_id) REFERENCES analysis_result (id, incident_id),
    CONSTRAINT model_call_answered_or_reason CHECK (
        CASE outcome
            WHEN 'ANSWERED' THEN reason IS NULL AND num_nulls(model, prompt_version, prompt_tokens, completion_tokens, seconds) = 0
            ELSE reason IS NOT NULL AND analysis_result_id IS NULL AND model IS NULL
            END)
);
CREATE INDEX model_call_incident_idx ON model_call (incident_id);
CREATE TRIGGER model_call_append_only
    BEFORE UPDATE OR DELETE
    ON model_call
    FOR EACH ROW
EXECUTE FUNCTION reject_modification();
CREATE TRIGGER model_call_no_truncate
    BEFORE TRUNCATE
    ON model_call
    FOR EACH STATEMENT
EXECUTE FUNCTION reject_modification();
