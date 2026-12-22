package io.github.gumwoo.defenseloop.audit;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * audit_log를 위치({@link AuditPosition}) 순으로 이어 읽는다. 콘솔 SSE의 원본이다. 규칙은 docs/design/incident-events.md.
 *
 * <p>행 ID는 INSERT할 때 정해지고 커밋 순서와 다를 수 있다. 그래서 아직 끝나지 않은 트랜잭션 가운데 가장 오래된 것(pg_snapshot_xmin)보다 앞선 트랜잭션의 기록만
 * 돌려준다. 이 경계 앞의 트랜잭션은 모두 끝났으므로, 경계 뒤에서 나중에 커밋되는 기록은 지금까지 돌려준 어떤 위치보다도 뒤에 온다.
 *
 * <p>트랜잭션 밖에서 부른다. 이미 무언가를 쓴 트랜잭션 안에서 부르면 그 트랜잭션이 경계를 붙잡아 이후 기록을 돌려주지 않는다.
 */
@Service
public class AuditFeed {

    private final JdbcClient jdbc;

    AuditFeed(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * 지금의 경계. 이 위치 앞의 기록은 모두 확정됐고 더 늘지 않는다.
     *
     * <p>이미 커밋된 기록이라도 경계보다 늦게 트랜잭션 ID를 받았으면 이 위치 뒤에 있다. 그래서 여기서부터 읽으면 이미 커밋된 기록을 받을 수도 있지만, 앞으로 커밋될 기록을
     * 놓치지는 않는다.
     */
    public AuditPosition head() {
        String xmin = jdbc.sql("SELECT pg_snapshot_xmin(pg_current_snapshot())::text")
                .query(String.class)
                .single();
        return new AuditPosition(Long.parseLong(xmin), 0);
    }

    /**
     * after 뒤에 확정된 subjectType 기록을 위치 순으로 최대 limit개 돌려준다.
     *
     * <p>끝나지 않은 트랜잭션이 있으면 그보다 늦게 트랜잭션 ID를 받은 트랜잭션의 기록은 이미 커밋됐어도 그 트랜잭션이 끝날 때까지 돌려주지 않는다. 빠뜨리지 않는 대신
     * 늦어진다.
     */
    public List<AuditRecord> readAfter(AuditPosition after, String subjectType, int limit) {
        if (after == null) {
            throw new IllegalArgumentException("after is required");
        }
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be positive: " + limit);
        }
        return jdbc.sql("""
                        SELECT tx_id::text AS tx_id, id, occurred_at, actor, action, subject_type, subject_id,
                               from_state, to_state, reason
                        FROM audit_log
                        WHERE subject_type = :subjectType
                          AND (tx_id, id) > (CAST(:txId AS xid8), :id)
                          AND tx_id < pg_snapshot_xmin(pg_current_snapshot())
                        ORDER BY tx_id, id
                        LIMIT :limit
                        """)
                .param("subjectType", subjectType)
                .param("txId", Long.toString(after.txId()))
                .param("id", after.id())
                .param("limit", limit)
                .query((rs, row) -> record(rs))
                .list();
    }

    /**
     * subjectType의 subjectIds에 대한 기록을 행 ID 순으로 돌려준다. 콘솔의 사건 기록이다.
     *
     * <p>이어 읽기용이 아니다. 지금 커밋된 기록을 한 번 읽으므로 경계를 보지 않는다. 같은 대상 안에서는 행 ID 순서가 기록한 순서다.
     */
    public List<AuditRecord> history(String subjectType, Collection<String> subjectIds) {
        if (subjectIds.isEmpty()) {
            return List.of();
        }
        return jdbc.sql("""
                        SELECT tx_id::text AS tx_id, id, occurred_at, actor, action, subject_type, subject_id,
                               from_state, to_state, reason
                        FROM audit_log
                        WHERE subject_type = :subjectType AND subject_id IN (:subjectIds)
                        ORDER BY id
                        """)
                .param("subjectType", subjectType)
                .param("subjectIds", subjectIds)
                .query((rs, row) -> record(rs))
                .list();
    }

    private static AuditRecord record(ResultSet rs) throws SQLException {
        return new AuditRecord(
                new AuditPosition(Long.parseLong(rs.getString("tx_id")), rs.getLong("id")),
                rs.getObject("occurred_at", OffsetDateTime.class).toInstant(),
                rs.getString("actor"),
                rs.getString("action"),
                rs.getString("subject_type"),
                rs.getString("subject_id"),
                rs.getString("from_state"),
                rs.getString("to_state"),
                rs.getString("reason"));
    }
}
