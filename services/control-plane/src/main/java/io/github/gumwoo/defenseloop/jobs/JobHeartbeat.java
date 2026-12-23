package io.github.gumwoo.defenseloop.jobs;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 작업 하나를 처리하는 동안 lease의 1/3마다 기한을 늘리는 스레드. {@link JobQueue#startHeartbeat}로 띄운다.
 *
 * <p>Spring의 예약 스레드를 쓰지 않는다. 기본값이 하나라, 워커가 작업을 처리하는 동안에는 돌지 않는다.
 */
public final class JobHeartbeat implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(JobHeartbeat.class);

    private final JobQueue jobs;
    private final JobLease lease;
    private final Duration length;
    private final CountDownLatch closed = new CountDownLatch(1);
    private volatile boolean lost;

    JobHeartbeat(JobQueue jobs, JobLease lease, Duration length) {
        this.jobs = jobs;
        this.lease = lease;
        this.length = length;
        Thread.ofPlatform().daemon().name("job-heartbeat").start(this::run);
    }

    /**
     * 마지막 연장까지 lease가 그대로였는지 본다. 오래 걸리는 일을 나눠 하면서 사이사이에 부른다. DB를 보지 않으므로, lease가 그대로일 때만 해야 하는 일은 {@link
     * JobQueue#extend}나 {@link JobQueue#succeed}로 확인한다.
     *
     * @throws IllegalStateException lease를 잃었다. 하던 일을 멈춘다
     */
    public void requireHeld() {
        if (lost) {
            throw new IllegalStateException("lease is lost: " + lease);
        }
    }

    private void run() {
        try {
            while (!closed.await(length.toMillis() / 3, TimeUnit.MILLISECONDS)) {
                if (!extend()) {
                    lost = true;
                    return;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private boolean extend() {
        try {
            return jobs.extend(lease, length);
        } catch (RuntimeException e) {
            // 잃었는지 모른다. 정책을 쓰거나 결과를 반영하기 전에는 DB에서 다시 확인한다.
            log.warn("작업의 lease를 늘리지 못했다. 다음 주기에 다시 한다. 작업 {}", lease.jobId(), e);
            return true;
        }
    }

    @Override
    public void close() {
        closed.countDown();
    }
}
