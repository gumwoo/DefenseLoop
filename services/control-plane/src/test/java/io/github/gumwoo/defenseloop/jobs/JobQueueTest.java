package io.github.gumwoo.defenseloop.jobs;

import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.UnexpectedRollbackException;
import org.springframework.transaction.support.TransactionTemplate;

/** 테스트끼리 DB를 공유하므로 테스트마다 새 kind를 써서 다른 테스트의 작업을 청구하지 않게 한다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
class JobQueueTest {

    private static final String OWNER = "worker:test";
    private static final Duration LEASE = Duration.ofSeconds(30);

    record JobRow(String state, int attempt, String leaseOwner, String lastError) {}

    @Autowired
    JobQueue queue;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TransactionTemplate transaction;

    @Test
    void enqueuedJobIsReady() {
        String kind = newKind();
        UUID incident = insertIncident();

        UUID job = queue.enqueue(kind, incident, null, "{\"a\": 1}");

        assertThat(row(job)).isEqualTo(new JobRow("READY", 0, null, null));
        ClaimedJob claimed = queue.claim(Set.of(kind), OWNER, LEASE).orElseThrow();
        assertThat(claimed.kind()).isEqualTo(kind);
        assertThat(claimed.incidentId()).isEqualTo(incident);
        assertThat(claimed.payload()).isEqualTo("{\"a\": 1}");
    }

    @Test
    void missingPayloadIsStoredAsEmptyObject() {
        String kind = newKind();
        queue.enqueue(kind, null, null, null);

        assertThat(queue.claim(Set.of(kind), OWNER, LEASE).orElseThrow().payload())
                .isEqualTo("{}");
    }

    @Test
    void sameIdempotencyKeyReturnsTheExistingJob() {
        String kind = newKind();
        String key = "key-" + UUID.randomUUID();

        UUID first = queue.enqueue(kind, null, key, null);
        UUID second = queue.enqueue(kind, null, key, null);

        assertThat(second).isEqualTo(first);
        assertThat(countOfKind(kind)).isEqualTo(1);
    }

    @Test
    void concurrentEnqueueWithTheSameKeyWaitsAndReturnsTheFirstJob() throws Exception {
        String kind = newKind();
        String key = "key-" + UUID.randomUUID();
        CountDownLatch inserted = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Future<UUID> first = pool.submit(() -> transaction.execute(status -> {
                UUID job = queue.enqueue(kind, null, key, null);
                inserted.countDown();
                awaitQuietly(release);
                return job;
            }));
            assertThat(inserted.await(10, SECONDS)).isTrue();
            // 첫 트랜잭션이 커밋하지 않은 동안 같은 키로 등록한다. 커밋을 기다렸다가 그 작업의 ID를 받아야 한다.
            Future<UUID> second = pool.submit(() -> queue.enqueue(kind, null, key, null));
            try {
                assertThat(waitForInsertBlockedOnLock()).isTrue();
            } finally {
                release.countDown();
            }

            assertThat(second.get(10, SECONDS)).isEqualTo(first.get(10, SECONDS));
        }
        assertThat(countOfKind(kind)).isEqualTo(1);
    }

    @Test
    void jobsWithoutIdempotencyKeyAreNotDeduplicated() {
        String kind = newKind();

        UUID first = queue.enqueue(kind, null, null, null);
        UUID second = queue.enqueue(kind, null, null, null);

        assertThat(second).isNotEqualTo(first);
        assertThat(countOfKind(kind)).isEqualTo(2);
    }

    @Test
    void enqueueJoinsCallerTransaction() {
        String kind = newKind();

        transaction.executeWithoutResult(status -> {
            queue.enqueue(kind, null, null, null);
            status.setRollbackOnly();
        });

        assertThat(countOfKind(kind)).isZero();
    }

    @Test
    void invalidArgumentsAreRejected() {
        JobLease lease = new JobLease(UUID.randomUUID(), OWNER, 1);
        List<ThrowingCallable> calls = List.of(
                () -> queue.enqueue(" ", null, null, null),
                () -> queue.enqueue("KIND", null, " ", null),
                () -> queue.enqueue("KIND", null, null, null, Duration.ofMillis(-1)),
                () -> queue.claim(Set.of(), OWNER, LEASE),
                () -> queue.claim(Set.of(" "), OWNER, LEASE),
                () -> queue.claim(Set.of("KIND"), " ", LEASE),
                () -> queue.claim(Set.of("KIND"), OWNER, Duration.ZERO),
                () -> queue.claim(Set.of("KIND"), OWNER, Duration.ofSeconds(-1)),
                () -> queue.claim(Set.of("KIND"), OWNER, Duration.ofMillis(999)),
                () -> queue.fail(lease, " "),
                () -> new JobLease(UUID.randomUUID(), OWNER, 0));

        for (ThrowingCallable call : calls) {
            assertThatThrownBy(call).isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void claimTakesTheOldestReadyJobOfTheRequestedKinds() {
        String kind = newKind();
        String otherKind = newKind();
        UUID newer = queue.enqueue(kind, null, null, null);
        UUID older = queue.enqueue(kind, null, null, null);
        UUID otherOldest = queue.enqueue(otherKind, null, null, null);
        setCreatedAt(newer, "2000-01-02T00:00:00Z");
        setCreatedAt(older, "2000-01-01T00:00:00Z");
        setCreatedAt(otherOldest, "1999-01-01T00:00:00Z");

        assertThat(claimedId(Set.of(kind))).contains(older);
        assertThat(claimedId(Set.of(kind))).contains(newer);
        assertThat(claimedId(Set.of(kind))).isEmpty();
        assertThat(claimedId(Set.of(kind, otherKind))).contains(otherOldest);
    }

    /** 미룬 작업은 먼저 들어왔어도 때가 될 때까지 건너뛰고, 다른 작업을 막지 않는다. */
    @Test
    void delayedJobIsClaimedOnlyWhenItIsDue() {
        String kind = newKind();
        UUID delayed = queue.enqueue(kind, null, null, null, Duration.ofMinutes(10));
        UUID ready = queue.enqueue(kind, null, null, null);
        setCreatedAt(delayed, "2000-01-01T00:00:00Z");
        assertThat(jdbc.sql("SELECT run_after - updated_at = interval '10 minutes' FROM job WHERE id = ?")
                        .param(delayed)
                        .query(Boolean.class)
                        .single())
                .isTrue();

        assertThat(claimedId(Set.of(kind))).contains(ready);
        assertThat(claimedId(Set.of(kind))).isEmpty();

        jdbc.sql("UPDATE job SET run_after = now() WHERE id = ?").param(delayed).update();
        assertThat(claimedId(Set.of(kind))).contains(delayed);
    }

    @Test
    void claimRecordsTheLeaseWithTheDatabaseClock() {
        String kind = newKind();
        UUID job = queue.enqueue(kind, null, null, null);

        ClaimedJob claimed = queue.claim(Set.of(kind), OWNER, LEASE).orElseThrow();

        assertThat(claimed.lease()).isEqualTo(new JobLease(job, OWNER, 1));
        assertThat(row(job)).isEqualTo(new JobRow("RUNNING", 1, OWNER, null));
        assertThat(jdbc.sql("SELECT lease_expires_at = updated_at + interval '30 seconds' FROM job WHERE id = ?")
                        .param(job)
                        .query(Boolean.class)
                        .single())
                .isTrue();
        assertThat(jdbc.sql("SELECT lease_expires_at FROM job WHERE id = ?")
                        .param(job)
                        .query((rs, i) -> rs.getObject(1, OffsetDateTime.class).toInstant())
                        .single())
                .isEqualTo(claimed.leaseExpiresAt());
    }

    @Test
    void claimCommitsEvenIfTheCallerRollsBack() {
        String kind = newKind();
        UUID job = queue.enqueue(kind, null, null, null);

        transaction.executeWithoutResult(status -> {
            assertThat(queue.claim(Set.of(kind), OWNER, LEASE)).isPresent();
            status.setRollbackOnly();
        });

        assertThat(row(job).state()).isEqualTo("RUNNING");
    }

    @Test
    void claimSkipsJobsLockedByAnotherTransaction() throws Exception {
        String kind = newKind();
        UUID locked = queue.enqueue(kind, null, null, null);
        UUID free = queue.enqueue(kind, null, null, null);
        setCreatedAt(locked, "2000-01-01T00:00:00Z");
        setCreatedAt(free, "2000-01-02T00:00:00Z");
        CountDownLatch lockHeld = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Future<?> holder = pool.submit(() -> transaction.executeWithoutResult(status -> {
                jdbc.sql("SELECT id FROM job WHERE id = :id FOR UPDATE")
                        .param("id", locked)
                        .query(UUID.class)
                        .single();
                lockHeld.countDown();
                awaitQuietly(release);
            }));
            assertThat(lockHeld.await(10, SECONDS)).isTrue();
            try {
                // SKIP LOCKED가 없으면 잠금이 풀릴 때까지 기다리므로 시간 안에 끝나지 않는다.
                Future<Optional<UUID>> claimer = pool.submit(() -> claimedId(Set.of(kind)));
                assertThat(claimer.get(5, SECONDS)).contains(free);
            } finally {
                release.countDown();
            }
            holder.get(10, SECONDS);
        }
        assertThat(row(locked).state()).isEqualTo("READY");
    }

    @Test
    void concurrentClaimsNeverTakeTheSameJob() throws Exception {
        String kind = newKind();
        List<UUID> jobs = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            jobs.add(queue.enqueue(kind, null, null, null));
        }
        int workers = 8;
        CountDownLatch start = new CountDownLatch(1);
        ConcurrentLinkedQueue<UUID> claimed = new ConcurrentLinkedQueue<>();

        try (ExecutorService pool = Executors.newFixedThreadPool(workers)) {
            List<Future<?>> results = new ArrayList<>();
            for (int i = 0; i < workers; i++) {
                String owner = "worker:" + i;
                results.add(pool.submit(() -> {
                    awaitQuietly(start);
                    // 청구가 끝없이 성공하는 버그가 있어도 테스트가 멈추지 않게 횟수를 제한한다.
                    for (int n = 0; n < jobs.size(); n++) {
                        Optional<ClaimedJob> next = queue.claim(Set.of(kind), owner, LEASE);
                        if (next.isEmpty()) {
                            break;
                        }
                        claimed.add(next.get().lease().jobId());
                    }
                }));
            }
            start.countDown();
            for (Future<?> result : results) {
                result.get(30, SECONDS);
            }
        }

        assertThat(claimed).hasSize(20).containsExactlyInAnyOrderElementsOf(jobs);
        assertThat(jobs).allSatisfy(job -> assertThat(row(job).attempt()).isEqualTo(1));
    }

    @Test
    void succeedWithTheLeaseFinishesTheJob() {
        ClaimedJob claimed = claimNew();

        assertThat(queue.succeed(claimed.lease())).isTrue();

        assertThat(row(claimed.lease().jobId())).isEqualTo(new JobRow("SUCCEEDED", 1, OWNER, null));
    }

    @Test
    void failWithTheLeaseRecordsTheError() {
        ClaimedJob claimed = claimNew();

        assertThat(queue.fail(claimed.lease(), "boom")).isTrue();

        assertThat(row(claimed.lease().jobId())).isEqualTo(new JobRow("FAILED", 1, OWNER, "boom"));
    }

    @Test
    void finishingWithAnotherLeaseIsRejectedAndLeavesTheJobRunning() {
        ClaimedJob claimed = claimNew();
        JobLease lease = claimed.lease();

        assertThat(queue.succeed(new JobLease(lease.jobId(), "worker:other", lease.attempt())))
                .isFalse();
        assertThat(queue.succeed(new JobLease(lease.jobId(), lease.owner(), lease.attempt() + 1)))
                .isFalse();
        assertThat(queue.fail(new JobLease(lease.jobId(), "worker:other", lease.attempt()), "late"))
                .isFalse();

        assertThat(row(lease.jobId())).isEqualTo(new JobRow("RUNNING", 1, OWNER, null));
    }

    @Test
    void jobThatWasNeverClaimedCannotBeFinished() {
        UUID job = queue.enqueue(newKind(), null, null, null);

        assertThat(queue.succeed(new JobLease(job, OWNER, 1))).isFalse();

        assertThat(row(job)).isEqualTo(new JobRow("READY", 0, null, null));
    }

    @Test
    void exceptionLeavesCallerTransactionRollbackOnly() {
        String kind = newKind();
        ClaimedJob claimed = claimNew();

        assertThatThrownBy(() -> transaction.executeWithoutResult(status -> {
                    queue.enqueue(kind, null, null, null);
                    assertThatThrownBy(() -> queue.fail(claimed.lease(), " "))
                            .isInstanceOf(IllegalArgumentException.class);
                }))
                .isInstanceOf(UnexpectedRollbackException.class);

        assertThat(countOfKind(kind)).isZero();
        assertThat(row(claimed.lease().jobId()).state()).isEqualTo("RUNNING");
    }

    @Test
    void finishedJobCannotBeFinishedAgain() {
        ClaimedJob claimed = claimNew();
        assertThat(queue.succeed(claimed.lease())).isTrue();

        assertThat(queue.succeed(claimed.lease())).isFalse();
        assertThat(queue.fail(claimed.lease(), "late")).isFalse();

        assertThat(row(claimed.lease().jobId())).isEqualTo(new JobRow("SUCCEEDED", 1, OWNER, null));
    }

    @Test
    void finishJoinsCallerTransaction() {
        ClaimedJob claimed = claimNew();

        transaction.executeWithoutResult(status -> {
            assertThat(queue.succeed(claimed.lease())).isTrue();
            status.setRollbackOnly();
        });

        assertThat(row(claimed.lease().jobId()).state()).isEqualTo("RUNNING");
        assertThat(queue.succeed(claimed.lease())).isTrue();
    }

    private static String newKind() {
        return "TEST_" + UUID.randomUUID();
    }

    private ClaimedJob claimNew() {
        String kind = newKind();
        queue.enqueue(kind, null, null, null);
        return queue.claim(Set.of(kind), OWNER, LEASE).orElseThrow();
    }

    private Optional<UUID> claimedId(Set<String> kinds) {
        return queue.claim(kinds, OWNER, LEASE).map(job -> job.lease().jobId());
    }

    /** 다른 연결의 INSERT INTO job이 잠금을 기다리는 상태가 될 때까지 최대 10초 본다. */
    private boolean waitForInsertBlockedOnLock() throws InterruptedException {
        long deadline = System.nanoTime() + SECONDS.toNanos(10);
        while (System.nanoTime() < deadline) {
            int waiting = jdbc.sql("""
                            SELECT count(*) FROM pg_stat_activity
                            WHERE pid <> pg_backend_pid() AND wait_event_type = 'Lock' AND query LIKE 'INSERT INTO job%'
                            """).query(Integer.class).single();
            if (waiting > 0) {
                return true;
            }
            Thread.sleep(20);
        }
        return false;
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            if (!latch.await(30, SECONDS)) {
                throw new IllegalStateException("latch timed out");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private UUID insertIncident() {
        return jdbc.sql("INSERT INTO incident (dedup_key, title, state) VALUES (?, 'test', 'DETECTED') RETURNING id")
                .param(UUID.randomUUID().toString())
                .query(UUID.class)
                .single();
    }

    private void setCreatedAt(UUID job, String createdAt) {
        jdbc.sql("UPDATE job SET created_at = CAST(:createdAt AS timestamptz) WHERE id = :id")
                .param("createdAt", createdAt)
                .param("id", job)
                .update();
    }

    private JobRow row(UUID job) {
        return jdbc.sql("SELECT state, attempt, lease_owner, last_error FROM job WHERE id = ?")
                .param(job)
                .query(JobRow.class)
                .single();
    }

    private int countOfKind(String kind) {
        return jdbc.sql("SELECT count(*) FROM job WHERE kind = ?")
                .param(kind)
                .query(Integer.class)
                .single();
    }
}
