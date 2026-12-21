-- 감사 기록에 그 행을 쓴 트랜잭션 ID를 남긴다.
-- 콘솔 SSE가 audit_log를 (tx_id, id) 순으로 이어 읽을 때, 먼저 ID를 받고 늦게 커밋한 기록을 건너뛰지 않기 위해서다.
-- 이유와 읽는 규칙은 docs/design/incident-events.md에 있다.
-- 이 마이그레이션 전에 있던 행은 이 마이그레이션의 트랜잭션 ID를 받는다.
ALTER TABLE audit_log
    ADD COLUMN tx_id xid8 NOT NULL DEFAULT pg_current_xact_id();

-- 쓰는 쪽이 값을 직접 넣어도 실제 트랜잭션 ID로 덮어쓴다. 다른 값이 들어가면 이어 읽기에서 기록이 빠질 수 있다.
CREATE FUNCTION set_audit_log_tx_id() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    NEW.tx_id := pg_current_xact_id();
    RETURN NEW;
END;
$$;

CREATE TRIGGER audit_log_set_tx_id
    BEFORE INSERT
    ON audit_log
    FOR EACH ROW
EXECUTE FUNCTION set_audit_log_tx_id();

CREATE INDEX audit_log_position_idx ON audit_log (tx_id, id);
