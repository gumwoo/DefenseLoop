package io.github.gumwoo.defenseloop.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

/**
 * 테스트끼리 DB를 공유하므로 테스트마다 다른 subject_type을 쓴다. 트랜잭션 순서를 직접 정해야 해서 Spring 트랜잭션 대신 연결을 따로 열어 쓴다.
 *
 * <p>트랜잭션 ID를 받은 다른 트랜잭션(다른 테스트, autovacuum의 ANALYZE 등)이 열려 있으면 경계가 늦어질 수 있다. 그래서 "받아야 한다"는 단언은 잠깐 다시 읽으며
 * 기다린다. JUnit은 기본으로 테스트를 하나씩 실행한다.
 */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
class AuditFeedTest {

    @Autowired
    AuditFeed feed;

    @Autowired
    DataSource dataSource;

    @Test
    void readsCommittedRecordsAfterThePositionInOrder() throws SQLException {
        String subject = newSubjectType();
        AuditPosition start = feed.head();
        try (Connection c = dataSource.getConnection()) {
            insert(c, subject, "a");
            insert(c, subject, "b");
            insert(c, subject, "c");
        }

        List<AuditRecord> all = awaitRead(start, subject, "a", "b", "c");
        assertThat(feed.readAfter(all.get(1).position(), subject, 10))
                .extracting(AuditRecord::subjectId)
                .containsExactly("c");
        assertThat(feed.readAfter(start, subject, 2))
                .extracting(AuditRecord::subjectId)
                .containsExactly("a", "b");
    }

    @Test
    void headSkipsRecordsCommittedBeforeIt() throws SQLException {
        String subject = newSubjectType();
        long beforeTx;
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            beforeTx = currentTxId(c);
            insert(c, subject, "before");
            c.commit();
        }

        AuditPosition head = awaitHeadAfter(beforeTx);
        try (Connection c = dataSource.getConnection()) {
            insert(c, subject, "after");
        }

        awaitRead(head, subject, "after");
    }

    /**
     * head를 잡을 때 열려 있던 트랜잭션의 기록은 놓치면 안 된다. head 전에 커밋됐지만 트랜잭션 ID가 그보다 늦은 기록은 다시 받는다(설계 문서의 "중복").
     */
    @Test
    void headDoesNotSkipATransactionStillOpenWhenItWasTaken() throws SQLException {
        String subject = newSubjectType();
        try (Connection open = dataSource.getConnection();
                Connection other = dataSource.getConnection()) {
            open.setAutoCommit(false);
            currentTxId(open);
            insert(other, subject, "committed-before-head");

            AuditPosition head = feed.head();
            insert(open, subject, "open-at-head");
            open.commit();

            awaitRead(head, subject, "open-at-head", "committed-before-head");
        }
    }

    @Test
    void readsOnlyTheRequestedSubjectType() throws SQLException {
        String subject = newSubjectType();
        String other = newSubjectType();
        AuditPosition start = feed.head();
        try (Connection c = dataSource.getConnection()) {
            insert(c, other, "other");
            insert(c, subject, "mine");
        }

        awaitRead(start, subject, "mine");
    }

    @Test
    void anUnfinishedTransactionHoldsBackRecordsCommittedAfterIt() throws SQLException {
        String subject = newSubjectType();
        AuditPosition start = feed.head();
        try (Connection slow = dataSource.getConnection();
                Connection fast = dataSource.getConnection()) {
            slow.setAutoCommit(false);
            insert(slow, subject, "slow");
            insert(fast, subject, "fast");

            assertThat(feed.readAfter(start, subject, 10)).isEmpty();

            slow.commit();
        }

        awaitRead(start, subject, "slow", "fast");
    }

    /**
     * 행 ID 순으로만 이어 읽으면 놓치는 경우. late는 행 ID를 먼저 받았지만 트랜잭션 ID는 early보다 늦게 받았고 늦게 커밋한다. early를 받은 뒤의 위치에서 이어 읽어도
     * late를 받아야 한다.
     */
    @Test
    void aRecordWithASmallerIdCommittedLaterIsNotSkipped() throws SQLException {
        String subject = newSubjectType();
        AuditPosition start = feed.head();
        try (Connection early = dataSource.getConnection();
                Connection late = dataSource.getConnection()) {
            early.setAutoCommit(false);
            late.setAutoCommit(false);
            long earlyTx = currentTxId(early);
            long lateTx = currentTxId(late);
            assertThat(lateTx).isGreaterThan(earlyTx);

            long lateId = insert(late, subject, "late");
            long earlyId = insert(early, subject, "early");
            assertThat(lateId).isLessThan(earlyId);
            early.commit();

            List<AuditRecord> first = awaitRead(start, subject, "early");

            late.commit();

            awaitRead(first.getFirst().position(), subject, "late");
        }
    }

    @Test
    void rolledBackRecordsAreNeverReturned() throws SQLException {
        String subject = newSubjectType();
        AuditPosition start = feed.head();
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            insert(c, subject, "rolled-back");
            c.rollback();
            c.setAutoCommit(true);
            insert(c, subject, "kept");
        }

        awaitRead(start, subject, "kept");
    }

    @Test
    void recordFieldsAreRead() throws SQLException {
        String subject = newSubjectType();
        AuditPosition start = feed.head();
        long id;
        try (Connection c = dataSource.getConnection();
                PreparedStatement ps = c.prepareStatement("""
                        INSERT INTO audit_log (actor, action, subject_type, subject_id, from_state, to_state, reason)
                        VALUES ('system:test', 'TEST', ?, 'x', 'A', 'B', 'why')
                        RETURNING id
                        """)) {
            ps.setString(1, subject);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                id = rs.getLong(1);
            }
        }

        AuditRecord record = awaitRead(start, subject, "x").getFirst();
        assertThat(record.position().id()).isEqualTo(id);
        assertThat(record.position().txId()).isGreaterThanOrEqualTo(start.txId());
        assertThat(record)
                .extracting(
                        AuditRecord::actor,
                        AuditRecord::action,
                        AuditRecord::subjectType,
                        AuditRecord::subjectId,
                        AuditRecord::fromState,
                        AuditRecord::toState,
                        AuditRecord::reason)
                .containsExactly("system:test", "TEST", subject, "x", "A", "B", "why");
        assertThat(record.occurredAt()).isNotNull();
    }

    @Test
    void txIdIsTheWritersTransactionEvenIfSetExplicitly() throws SQLException {
        String subject = newSubjectType();
        AuditPosition start = feed.head();
        long tx;
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            tx = currentTxId(c);
            try (PreparedStatement ps = c.prepareStatement("""
                    INSERT INTO audit_log (actor, action, subject_type, subject_id, tx_id)
                    VALUES ('system:test', 'TEST', ?, 'forged', '1'::xid8)
                    """)) {
                ps.setString(1, subject);
                ps.executeUpdate();
            }
            c.commit();
        }

        assertThat(awaitRead(start, subject, "forged").getFirst().position().txId())
                .isEqualTo(tx);
    }

    @Test
    void invalidArgumentsAreRejected() {
        assertThatThrownBy(() -> feed.readAfter(null, "incident", 10)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> feed.readAfter(feed.head(), "incident", 0))
                .isInstanceOf(IllegalArgumentException.class);
    }

    /** 경계가 다른 트랜잭션에 잠깐 붙잡혀도 실패하지 않게, 기대한 기록이 나올 때까지 최대 5초 다시 읽는다. */
    private List<AuditRecord> awaitRead(AuditPosition after, String subject, String... expected) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        List<AuditRecord> records = feed.readAfter(after, subject, 10);
        while (!subjectIds(records).equals(List.of(expected)) && System.nanoTime() < deadline) {
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(50));
            records = feed.readAfter(after, subject, 10);
        }
        assertThat(records).extracting(AuditRecord::subjectId).containsExactly(expected);
        return records;
    }

    /** 경계가 tx를 넘을 때까지 기다린다. tx보다 먼저 트랜잭션 ID를 받은 다른 트랜잭션(autovacuum의 ANALYZE 등)이 열려 있으면 경계가 늦어질 수 있다. */
    private AuditPosition awaitHeadAfter(long tx) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        AuditPosition head = feed.head();
        while (head.txId() <= tx && System.nanoTime() < deadline) {
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(50));
            head = feed.head();
        }
        assertThat(head.txId()).isGreaterThan(tx);
        return head;
    }

    private static List<String> subjectIds(List<AuditRecord> records) {
        return records.stream().map(AuditRecord::subjectId).toList();
    }

    private static String newSubjectType() {
        return "test-" + UUID.randomUUID();
    }

    private static long insert(Connection c, String subjectType, String subjectId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("""
                INSERT INTO audit_log (actor, action, subject_type, subject_id)
                VALUES ('system:test', 'TEST', ?, ?)
                RETURNING id
                """)) {
            ps.setString(1, subjectType);
            ps.setString(2, subjectId);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    private static long currentTxId(Connection c) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT pg_current_xact_id()::text");
                ResultSet rs = ps.executeQuery()) {
            rs.next();
            return Long.parseLong(rs.getString(1));
        }
    }
}
