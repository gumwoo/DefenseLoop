package io.github.gumwoo.defenseloop.connectivity;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Check;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Result;
import io.github.gumwoo.defenseloop.connectivity.NetworkMatrix.Connection;
import io.github.gumwoo.defenseloop.connectivity.ProbeClient.Attempt;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** 네임스페이스 하나의 통신을 매트릭스대로 시험하고 결과를 저장한다. */
public class ConnectivityRuns {

    private final String assetId;
    private final NetworkMatrix matrix;
    private final ProbeClient probes;
    private final JdbcClient jdbc;

    ConnectivityRuns(String assetId, NetworkMatrix matrix, ProbeClient probes, JdbcClient jdbc) {
        this.assetId = assetId;
        this.matrix = matrix;
        this.probes = probes;
        this.jdbc = jdbc;
    }

    /** 시험하는 네임스페이스(asset.id). */
    public String assetId() {
        return assetId;
    }

    /** 매트릭스의 통신을 모두 동시에 시험한다. 저장하지는 않는다. 막힌 통신은 세 번 다 기다리므로 9초쯤 걸린다. */
    public ConnectivityRun run() throws InterruptedException {
        Instant startedAt = now();
        List<Callable<Check>> checks = matrix.connections().stream()
                .map(connection -> (Callable<Check>) () -> check(connection))
                .toList();
        List<Future<Check>> done;
        try (ExecutorService threads = Executors.newVirtualThreadPerTaskExecutor()) {
            done = threads.invokeAll(checks);
        }
        return new ConnectivityRun(
                UUID.randomUUID(),
                matrix.sha256(),
                startedAt,
                now(),
                done.stream().map(ConnectivityRuns::resultOf).toList());
    }

    /** 결과를 근거나 사건과 함께 남기는 트랜잭션에서 부른다. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void save(ConnectivityRun run) {
        jdbc.sql("""
                        INSERT INTO connectivity_run (id, asset_id, matrix_sha256, started_at, finished_at)
                        VALUES (:id, :assetId, :matrix, :startedAt, :finishedAt)
                        """)
                .param("id", run.id())
                .param("assetId", assetId)
                .param("matrix", run.matrixSha256())
                .param("startedAt", run.startedAt().atOffset(ZoneOffset.UTC))
                .param("finishedAt", run.finishedAt().atOffset(ZoneOffset.UTC))
                .update();
        for (Check check : run.checks()) {
            jdbc.sql("""
                            INSERT INTO connectivity_check
                                (run_id, name, source, destination, port, allowed, result, attempts)
                            VALUES (:runId, :name, :source, :destination, :port, :allowed, :result, :attempts)
                            """)
                    .param("runId", run.id())
                    .param("name", check.name())
                    .param("source", check.source())
                    .param("destination", check.destination())
                    .param("port", check.port())
                    .param("allowed", check.allowed())
                    .param("result", check.result().name())
                    .param("attempts", check.attempts().toArray(String[]::new))
                    .update();
        }
    }

    private Check check(Connection connection) {
        List<Attempt> attempts = probes.connect(connection);
        return new Check(
                connection.name(),
                connection.source(),
                connection.destination(),
                connection.port(),
                connection.allowed(),
                judge(connection, attempts),
                attempts.stream().map(Attempt::name).toList());
    }

    /**
     * 시간 초과라고 모두 정책이 막은 것은 아니다. 연결할 Pod가 없어도 시간 초과로 보일 수 있어, 목적지의 프로브가 같은 Service의 다른 포트로 답할 때만 막힌 것으로 본다.
     */
    private Result judge(Connection connection, List<Attempt> attempts) {
        if (attempts.contains(Attempt.CONNECTED)) {
            return Result.OPEN;
        }
        boolean timedOut =
                attempts.size() == ProbeClient.ATTEMPTS && attempts.stream().allMatch(Attempt.TIMEOUT::equals);
        return timedOut && probes.answers(connection.destination()) ? Result.BLOCKED : Result.UNKNOWN;
    }

    private Instant now() {
        return jdbc.sql("SELECT clock_timestamp()")
                .query(OffsetDateTime.class)
                .single()
                .toInstant();
    }

    private static Check resultOf(Future<Check> done) {
        try {
            return done.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        } catch (ExecutionException e) {
            throw new IllegalStateException(e.getCause());
        }
    }
}
