package io.github.gumwoo.defenseloop.jobs;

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
 * <p>청구는 lease를 기록하고 바로 커밋한다. 완료는 청구할 때 받은 lease(작업 ID, 워커, 시도 번호)가 그대로일 때만 반영된다(펜싱). heartbeat 연장과 lease가
 * 지난 작업의 재청구는 아직 없다(4단계).
 *
 * <p>enqueue·succeed·fail은 호출한 쪽 트랜잭션에 참여한다. 결과를 돌려받으면 그 트랜잭션을 계속 쓸 수 있다. 예외(인자 오류, 없는 사건 ID 같은 제약 위반)가
 * 나면 호출한 쪽 트랜잭션은 롤백만 할 수 있다.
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
     * kinds 가운데 실행할 때가 됐고(run_after) 가장 먼저 들어온(created_at) READY 작업 하나를 RUNNING으로 바꾸고, 시도 번호를 1 올리고, lease를
     * 기록한다. 다른 트랜잭션이 잠근 행은 기다리지 않고 건너뛴다(SKIP LOCKED).
     *
     * <p>호출한 쪽 트랜잭션과 상관없이 따로 커밋한다. 작업은 DB 트랜잭션 밖에서 외부 호출을 하므로 청구 트랜잭션을 그동안 열어 둘 수 없고, lease 기록이 남아 있어야
     * 하기 때문이다. 트랜잭션 밖에서 부른다. 안에서 부르면 연결을 하나 더 쓰고, 호출한 쪽이 롤백해도 청구는 남는다. lease 만료 시각은 DB 시계(now())로 정한다.
     *
     * @param lease 1초 이상. DB interval은 마이크로초 단위라 그보다 짧으면 길이가 0이 된다.
     * @return 청구할 작업이 없으면 빈 값
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Optional<ClaimedJob> claim(Set<String> kinds, String owner, Duration lease) {
        if (kinds == null || kinds.isEmpty()) {
            throw new IllegalArgumentException("kinds is required");
        }
        kinds.forEach(kind -> requireText(kind, "kind"));
        requireText(owner, "owner");
        if (lease == null || lease.compareTo(MIN_LEASE) < 0) {
            throw new IllegalArgumentException("lease must be at least " + MIN_LEASE + ": " + lease);
        }
        return jdbc.sql("""
                        WITH next AS (
                            SELECT id
                            FROM job
                            WHERE state = 'READY' AND kind IN (:kinds) AND run_after <= now()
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
                .query((rs, row) -> new ClaimedJob(
                        new JobLease(rs.getObject("id", UUID.class), rs.getString("lease_owner"), rs.getInt("attempt")),
                        rs.getString("kind"),
                        rs.getObject("incident_id", UUID.class),
                        rs.getString("payload"),
                        rs.getObject("lease_expires_at", OffsetDateTime.class).toInstant()))
                .optional();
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
     * 작업을 FAILED로 끝내고 오류를 기록한다. 재시도는 아직 없다(4단계).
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

    private static void requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
    }
}
