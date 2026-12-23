package io.github.gumwoo.defenseloop.jobs;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * PostgreSQL 작업 큐. 규칙은 docs/design/job-queue.md를 따른다.
 *
 * <p>청구는 lease를 기록하고 바로 커밋한다. 연장과 완료는 청구할 때 받은 lease(작업 ID, 워커, 시도 번호)가 그대로일 때만 반영된다(펜싱). 끝내지 않은 채 lease가 지난
 * 작업은 시도 번호를 올려 다시 청구한다. 그 규칙은 docs/design/job-recovery.md에 있다.
 *
 * <p>enqueue·extend·succeed·fail은 호출한 쪽 트랜잭션에 참여한다. 결과를 돌려받으면 그 트랜잭션을 계속 쓸 수 있다. 예외(인자 오류, 없는 사건 ID 같은 제약
 * 위반)가 나면 호출한 쪽 트랜잭션은 롤백만 할 수 있다.
 */
@Service
public class JobQueue {

    private static final Duration MIN_LEASE = Duration.ofSeconds(1);

    private final JdbcClient jdbc;

    JobQueue(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * 작업을 READY로 넣는다. 호출한 쪽에 트랜잭션이 있으면 거기에 참여한다. 그래서 사건 상태 전이와 다음 작업 등록을 한 트랜잭션에 묶을 수 있다.
     *
     * <p>idempotencyKey가 같은 작업이 이미 있으면 새로 넣지 않고 그 작업의 ID를 돌려준다. 이때 kind·incidentId·payload가 같은지는 확인하지 않는다.
     * READ COMMITTED(PostgreSQL 기본)를 전제로 한다. 호출한 쪽이 REPEATABLE READ 이상이면 같은 키를 동시에 등록할 때 직렬화 실패 예외가 난다.
     *
     * @param incidentId 사건과 관계없는 작업이면 null
     * @param idempotencyKey 중복 등록을 막을 필요가 없으면 null. 빈 문자열은 받지 않는다.
     * @param payload JSON 문자열. null이면 빈 객체
     */
    @Transactional
    public UUID enqueue(String kind, UUID incidentId, String idempotencyKey, String payload) {
        return enqueue(kind, incidentId, idempotencyKey, payload, Duration.ZERO);
    }

    /**
     * delay가 지난 뒤에 청구할 작업을 넣는다. 나머지는 {@link #enqueue(String, UUID, String, String)}와 같다.
     *
     * @param delay 이 트랜잭션이 시작한 시각(now())부터 센다. 0 이상
     */
    @Transactional
    public UUID enqueue(String kind, UUID incidentId, String idempotencyKey, String payload, Duration delay) {
        requireText(kind, "kind");
        if (delay == null || delay.isNegative()) {
            throw new IllegalArgumentException("delay must not be negative: " + delay);
        }
        if (idempotencyKey != null && idempotencyKey.isBlank()) {
            throw new IllegalArgumentException("idempotencyKey must not be blank");
        }
        Optional<UUID> inserted = jdbc.sql("""
                        INSERT INTO job (kind, incident_id, idempotency_key, payload, run_after)
                        VALUES (:kind, :incidentId, :idempotencyKey, CAST(:payload AS jsonb),
                                now() + make_interval(secs => :delaySeconds))
                        ON CONFLICT (idempotency_key) DO NOTHING
                        RETURNING id
                        """)
                .param("kind", kind)
                .param("incidentId", incidentId)
                .param("idempotencyKey", idempotencyKey)
                .param("payload", payload == null ? "{}" : payload)
                .param("delaySeconds", seconds(delay))
                .query(UUID.class)
                .optional();
        if (inserted.isPresent()) {
            return inserted.get();
        }
        // 충돌은 idempotency_key가 있을 때만 난다(NULL끼리는 겹치지 않는다).
        return jdbc.sql("SELECT id FROM job WHERE idempotency_key = :idempotencyKey")
                .param("idempotencyKey", idempotencyKey)
                .query(UUID.class)
                .single();
    }

    /**
     * kinds 가운데 실행할 때가 된(run_after) READY 작업과 lease가 지난 RUNNING 작업에서 가장 먼저 들어온(created_at) 하나를 RUNNING으로 바꾸고,
     * 시도 번호를 1 올리고, lease를 기록한다. 최대 시도를 다 쓴 작업은 가져가지 않는다({@link #findExhausted}). 다른 트랜잭션이 잠근 행은 기다리지 않고
     * 건너뛴다(SKIP LOCKED).
     *
     * <p>호출한 쪽 트랜잭션과 상관없이 따로 커밋한다. 작업은 DB 트랜잭션 밖에서 외부 호출을 하므로 청구 트랜잭션을 그동안 열어 둘 수 없고, lease 기록이 남아 있어야
     * 하기 때문이다. 트랜잭션 밖에서 부른다. 안에서 부르면 연결을 하나 더 쓰고, 호출한 쪽이 롤백해도 청구는 남는다. lease 만료 시각은 DB 시계(now())로 정한다.
     *
     * @param lease 1초 이상. DB interval은 마이크로초 단위라 그보다 짧으면 길이가 0이 된다.
     * @return 청구할 작업이 없으면 빈 값
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Optional<ClaimedJob> claim(Set<String> kinds, String owner, Duration lease) {
        requireKinds(kinds);
        requireText(owner, "owner");
        requireLength(lease);
        return jdbc.sql("""
                        WITH next AS (
                            SELECT id
                            FROM job
                            WHERE kind IN (:kinds)
                              AND (state = 'READY' AND run_after <= now()
                                   OR state = 'RUNNING' AND lease_expires_at < now())
                              AND attempt < max_attempts
                            ORDER BY created_at
                            LIMIT 1
                            FOR UPDATE SKIP LOCKED
                        )
                        UPDATE job
                        SET state            = 'RUNNING',
                            attempt          = job.attempt + 1,
                            lease_owner      = :owner,
                            lease_expires_at = now() + make_interval(secs => :leaseSeconds),
                            updated_at       = now()
                        FROM next
                        WHERE job.id = next.id
                        RETURNING job.id, job.kind, job.incident_id, job.payload::text AS payload, job.attempt,
                                  job.lease_owner, job.lease_expires_at
                        """)
                .param("kinds", List.copyOf(kinds))
                .param("owner", owner)
                .param("leaseSeconds", seconds(lease))
                .query(JobQueue::claimed)
                .optional();
    }

    /**
     * 작업을 처리하는 동안 lease를 연장하는 스레드를 띄운다. 처리가 끝나면 예외가 났더라도 닫는다. 닫지 않으면 끝내지 못한 작업을 아무도 다시 가져가지 못한다.
     *
     * @param length {@link #claim}에 준 길이
     */
    public JobHeartbeat startHeartbeat(JobLease lease, Duration length) {
        requireLength(length);
        return new JobHeartbeat(this, lease, length);
    }

    /**
     * lease를 지금부터 length만큼으로 늘린다. 이미 지났어도 아무도 가져가지 않았으면 늘린다. 호출한 쪽 트랜잭션에 참여하고, 그 트랜잭션이 끝날 때까지 작업 행을 잠근다. 그래서
     * lease가 그대로일 때만 해야 하는 일과 같은 트랜잭션에 묶을 수 있다.
     *
     * @return false면 lease를 잃었다. {@link #succeed(JobLease)}와 같다.
     */
    @Transactional
    public boolean extend(JobLease lease, Duration length) {
        requireLength(length);
        // now()는 트랜잭션이 시작한 시각이다. 그 트랜잭션이 다른 잠금을 기다렸으면 그만큼 짧아지므로 지금 시각을 쓴다.
        return jdbc.sql("""
                        UPDATE job
                        SET lease_expires_at = clock_timestamp() + make_interval(secs => :leaseSeconds), updated_at = now()
                        WHERE id = :id AND state = 'RUNNING' AND lease_owner = :owner AND attempt = :attempt
                        """)
                        .param("leaseSeconds", seconds(length))
                        .param("id", lease.jobId())
                        .param("owner", lease.owner())
                        .param("attempt", lease.attempt())
                        .update()
                == 1;
    }

    /**
     * kinds 가운데 최대 시도를 다 쓰고도 끝나지 않은 채 lease가 지난 작업 하나를 찾는다. 잠그거나 바꾸지 않는다. 끝낼 때는 {@link #failExhausted}를 쓴다.
     *
     * @return 마지막 시도의 lease가 든 작업
     */
    public Optional<ClaimedJob> findExhausted(Set<String> kinds) {
        requireKinds(kinds);
        return jdbc.sql("""
                        SELECT id, kind, incident_id, payload::text AS payload, attempt, lease_owner, lease_expires_at
                        FROM job
                        WHERE kind IN (:kinds) AND state = 'RUNNING' AND lease_expires_at < now()
                          AND attempt >= max_attempts
                        ORDER BY created_at
                        LIMIT 1
                        """)
                .param("kinds", List.copyOf(kinds))
                .query(JobQueue::claimed)
                .optional();
    }

    /**
     * {@link #findExhausted}로 찾은 작업을 FAILED로 끝낸다. 호출한 쪽 트랜잭션에 참여하므로 사건을 사람에게 넘기는 전이와 묶을 수 있다.
     *
     * @return false면 그사이 마지막 시도가 끝냈거나 lease를 늘렸거나, 다른 워커가 먼저 끝냈다. 사건을 옮기지 않아야 한다.
     */
    @Transactional
    public boolean failExhausted(JobLease lease) {
        return jdbc.sql("""
                        UPDATE job
                        SET state = 'FAILED', last_error = 'gave up after ' || attempt || ' attempts', updated_at = now()
                        WHERE id = :id AND state = 'RUNNING' AND lease_owner = :owner AND attempt = :attempt
                          AND lease_expires_at < now() AND attempt >= max_attempts
                        """)
                        .param("id", lease.jobId())
                        .param("owner", lease.owner())
                        .param("attempt", lease.attempt())
                        .update()
                == 1;
    }

    private static ClaimedJob claimed(ResultSet rs, int row) throws SQLException {
        return new ClaimedJob(
                new JobLease(rs.getObject("id", UUID.class), rs.getString("lease_owner"), rs.getInt("attempt")),
                rs.getString("kind"),
                rs.getObject("incident_id", UUID.class),
                rs.getString("payload"),
                rs.getObject("lease_expires_at", OffsetDateTime.class).toInstant());
    }

    /**
     * 작업을 SUCCEEDED로 끝낸다. 호출한 쪽 트랜잭션에 참여하므로 사건 상태 전이와 같은 트랜잭션에 묶을 수 있다.
     *
     * @return false면 이 lease로는 끝낼 수 없다(이미 끝났거나, 다른 시도로 넘어갔거나, 청구된 적이 없거나, 없는 작업이다). 이 시도의 결과는 반영하지
     *     않아야 한다.
     */
    @Transactional
    public boolean succeed(JobLease lease) {
        return finish(lease, "SUCCEEDED", null);
    }

    /**
     * 작업을 FAILED로 끝내고 오류를 기록한다. 다시 시도하지 않는다. 다시 시도할 작업은 끝내지 않고 lease가 지나게 둔다.
     *
     * @return false면 이 lease로는 끝낼 수 없다. {@link #succeed(JobLease)}와 같다.
     */
    @Transactional
    public boolean fail(JobLease lease, String error) {
        requireText(error, "error");
        return finish(lease, "FAILED", error);
    }

    private boolean finish(JobLease lease, String state, String error) {
        return jdbc.sql("""
                        UPDATE job
                        SET state = :state, last_error = :error, updated_at = now()
                        WHERE id = :id AND state = 'RUNNING' AND lease_owner = :owner AND attempt = :attempt
                        """)
                        .param("state", state)
                        .param("error", error)
                        .param("id", lease.jobId())
                        .param("owner", lease.owner())
                        .param("attempt", lease.attempt())
                        .update()
                == 1;
    }

    /** toNanos()는 약 292년이 넘으면 넘친다. 초와 나노초를 따로 더한다. */
    private static double seconds(Duration duration) {
        return duration.getSeconds() + duration.getNano() / 1_000_000_000.0;
    }

    private static void requireKinds(Set<String> kinds) {
        if (kinds == null || kinds.isEmpty()) {
            throw new IllegalArgumentException("kinds is required");
        }
        kinds.forEach(kind -> requireText(kind, "kind"));
    }

    private static void requireLength(Duration lease) {
        if (lease == null || lease.compareTo(MIN_LEASE) < 0) {
            throw new IllegalArgumentException("lease must be at least " + MIN_LEASE + ": " + lease);
        }
    }

    private static void requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
    }
}
