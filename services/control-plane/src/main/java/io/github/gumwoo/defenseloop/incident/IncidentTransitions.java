package io.github.gumwoo.defenseloop.incident;

import io.github.gumwoo.defenseloop.audit.AuditEntry;
import io.github.gumwoo.defenseloop.audit.AuditLog;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 사건 상태 전이. 규칙은 docs/design/incident-state-machine.md의 "전이 규칙"을 따른다.
 *
 * <p>상태 변경과 감사 기록은 한 트랜잭션에 묶인다. 호출한 쪽에 트랜잭션이 있으면 거기에 참여한다. 그래서 lease를 확인하는 조건부 UPDATE와 같은 트랜잭션에 묶을 수
 * 있다. 펜싱 조건은 이 메서드가 아니라 호출한 쪽이 건다.
 */
@Service
public class IncidentTransitions {

    public enum Result {
        /** 상태를 바꾸고 감사 로그를 남겼다. */
        APPLIED,
        /**
         * 사건이 이미 expected 상태가 아니다. 다른 작업이 먼저 옮긴 것이므로 그 결과를 따른다. READ COMMITTED(PostgreSQL 기본)를 전제로 한다. 호출한 쪽이 REPEATABLE
         * READ 이상이면 이 결과 대신 직렬화 실패 예외가 난다.
         */
        STALE,
        NOT_FOUND,
        /** 같은 대상 자산을 다른 사건이 바꾸는 중이다. 사건은 그대로 두고 나중에 다시 시도한다. */
        TARGET_BUSY
    }

    static final String ACTION = "INCIDENT_TRANSITION";
    static final String SUBJECT_TYPE = "incident";
    private static final String LOCK_INDEX = "incident_one_change_per_target";

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final TransactionTemplate savepoint;

    IncidentTransitions(JdbcClient jdbc, AuditLog audit, PlatformTransactionManager transactionManager) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.savepoint = new TransactionTemplate(transactionManager);
        this.savepoint.setPropagationBehavior(TransactionDefinition.PROPAGATION_NESTED);
    }

    /**
     * expected 상태인 사건을 next로 옮긴다.
     *
     * <p>결과를 돌려받으면 호출한 쪽 트랜잭션은 계속 쓸 수 있다. 예외가 나면 호출한 쪽 트랜잭션은 롤백만 할 수 있다(rollback-only).
     *
     * @throws IllegalArgumentException 전이표에 없는 전이이거나 actor·reason이 비었을 때. UPDATE를 실행하기 전에 던진다.
     */
    @Transactional
    public Result transition(UUID incidentId, IncidentState expected, IncidentState next, String actor, String reason) {
        if (!expected.canTransitionTo(next)) {
            throw new IllegalArgumentException("transition not allowed: " + expected + " -> " + next);
        }
        if (reason == null || reason.isBlank()) {
            throw new IllegalArgumentException("reason is required");
        }
        AuditEntry entry = new AuditEntry(
                actor, ACTION, SUBJECT_TYPE, incidentId.toString(), expected.name(), next.name(), reason);

        int updated;
        try {
            // PostgreSQL은 문장 하나가 실패하면 트랜잭션 전체를 못 쓰게 된다. savepoint 안에서 실행해 잠금 충돌 뒤에도 호출한 쪽 트랜잭션을 계속 쓸 수 있게 한다.
            updated = savepoint.execute(status -> jdbc.sql("""
                            UPDATE incident
                            SET state = :next, state_changed_at = now(), updated_at = now()
                            WHERE id = :id AND state = :expected
                            """)
                    .param("next", next.name())
                    .param("id", incidentId)
                    .param("expected", expected.name())
                    .update());
        } catch (DuplicateKeyException e) {
            // 지금 스키마에서 이 UPDATE가 걸릴 수 있는 유니크 제약은 잠금 인덱스뿐이다(dedup_key와 id는 바꾸지 않는다).
            // 나중에 다른 유니크 제약이 생겨도 TARGET_BUSY로 잘못 읽지 않게 이름을 확인한다.
            if (e.getMessage() == null || !e.getMessage().contains(LOCK_INDEX)) {
                throw e;
            }
            return Result.TARGET_BUSY;
        }

        if (updated == 0) {
            boolean exists = jdbc.sql("SELECT EXISTS (SELECT 1 FROM incident WHERE id = :id)")
                    .param("id", incidentId)
                    .query(Boolean.class)
                    .single();
            return exists ? Result.STALE : Result.NOT_FOUND;
        }
        audit.record(entry);
        return Result.APPLIED;
    }
}
