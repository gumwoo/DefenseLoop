package io.github.gumwoo.defenseloop.audit;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * audit_log에 기록을 추가한다.
 *
 * <p>기록은 기록 대상의 변경과 같은 트랜잭션에 있어야 한다. 그래서 트랜잭션 밖에서 부르면 예외가 난다(MANDATORY). 다만 MANDATORY는 트랜잭션이 있는지만 확인한다. 변경과 같은
 * 트랜잭션에서 부르는 것은 호출한 쪽 책임이다.
 */
@Service
public class AuditLog {

    private final JdbcClient jdbc;

    AuditLog(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void record(AuditEntry entry) {
        jdbc.sql("""
                        INSERT INTO audit_log (actor, action, subject_type, subject_id, from_state, to_state, reason)
                        VALUES (:actor, :action, :subjectType, :subjectId, :fromState, :toState, :reason)
                        """)
                .param("actor", entry.actor())
                .param("action", entry.action())
                .param("subjectType", entry.subjectType())
                .param("subjectId", entry.subjectId())
                .param("fromState", entry.fromState())
                .param("toState", entry.toState())
                .param("reason", entry.reason())
                .update();
    }
}
