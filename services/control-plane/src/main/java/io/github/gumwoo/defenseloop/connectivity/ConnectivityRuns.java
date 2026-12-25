package io.github.gumwoo.defenseloop.connectivity;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Check;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Result;
import io.github.gumwoo.defenseloop.connectivity.NetworkMatrix.Connection;
import io.github.gumwoo.defenseloop.connectivity.ProbeClient.Attempt;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** 네임스페이스 하나의 통신을 매트릭스대로 시험하고 결과를 저장한다. */
public class ConnectivityRuns {

    /**
     * 매트릭스가 한 서비스로 들어오게 허용한 통신.
     *
     * @param sources 허용한 출발지. 하나도 없을 수 있다
     */
    public record Allowed(int port, Set<String> sources) {}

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

    /** 지금 쓰는 매트릭스의 해시. {@link ConnectivityRun#matrixSha256()}과 견준다. */
    public String matrixSha256() {
        return matrix.sha256();
    }

    /** @return 매트릭스에 이 서비스로 가는 통신이 없으면 빈 값 */
    public Optional<Allowed> allowedTo(String destination) {
        List<Connection> incoming = matrix.connections().stream()
                .filter(it -> it.destination().equals(destination))
                .toList();
        return incoming.isEmpty()
                ? Optional.empty()
                : Optional.of(new Allowed(
                        incoming.getFirst().port(), // 한 목적지의 포트는 모두 같다.
                        incoming.stream()
                                .filter(Connection::allowed)
                                .map(Connection::source)
                                .collect(Collectors.toSet())));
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

    /**
     * 결과를 근거나 사건과 함께 남기는 트랜잭션에서 부른다.
     *
     * @param policyRevisionId 대응하면서 시험한 것이면 그때의 정책(policy_revision). 탐지에서는 null
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public void save(ConnectivityRun run, UUID policyRevisionId) {
        jdbc.sql("""
                        INSERT INTO connectivity_run
                            (id, asset_id, policy_revision_id, matrix_sha256, started_at, finished_at)
                        VALUES (:id, :assetId, :policyRevisionId, :matrix, :startedAt, :finishedAt)
                        """)
                .param("id", run.id())
                .param("assetId", assetId)
                .param("policyRevisionId", policyRevisionId)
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

    /** 저장해 둔 결과. 시험은 이름 순서다. */
    public ConnectivityRun find(UUID id) {
        List<Check> checks = jdbc.sql("""
                        SELECT name, source, destination, port, allowed, result, attempts
                        FROM connectivity_check WHERE run_id = :id ORDER BY name
                        """)
                .param("id", id)
                .query((rs, row) -> new Check(
                        rs.getString("name"),
                        rs.getString("source"),
                        rs.getString("destination"),
                        rs.getInt("port"),
                        rs.getBoolean("allowed"),
                        Result.valueOf(rs.getString("result")),
                        List.of((String[]) rs.getArray("attempts").getArray())))
                .list();
        return jdbc.sql("SELECT matrix_sha256, started_at, finished_at FROM connectivity_run WHERE id = :id")
                .param("id", id)
                .query((rs, row) -> new ConnectivityRun(
                        id,
                        rs.getString("matrix_sha256"),
                        rs.getObject("started_at", OffsetDateTime.class).toInstant(),
                        rs.getObject("finished_at", OffsetDateTime.class).toInstant(),
                        checks))
                .single();
    }

    private Check check(Connection connection) {
        boolean aliveBefore = probes.answers(connection.destination());
        List<Attempt> attempts = probes.connect(connection);
        return new Check(
                connection.name(),
                connection.source(),
                connection.destination(),
                connection.port(),
                connection.allowed(),
                judge(connection, aliveBefore, attempts),
                attempts.stream().map(Attempt::name).toList());
    }

    /**
     * 시간 초과라고 모두 정책이 막은 것은 아니다. 연결할 Pod가 없어도 시간 초과로 보일 수 있어, 목적지의 프로브가 같은 Service의 다른 포트로 답할 때만 막힌 것으로 본다. 연결해
     * 보는 동안 다시 뜬 것을 막힌 것으로 보지 않게, 시도하기 전과 뒤에 모두 답해야 한다.
     */
    private Result judge(Connection connection, boolean aliveBefore, List<Attempt> attempts) {
        if (attempts.contains(Attempt.CONNECTED)) {
            return Result.OPEN;
        }
        boolean timedOut =
                attempts.size() == ProbeClient.ATTEMPTS && attempts.stream().allMatch(Attempt.TIMEOUT::equals);
        return aliveBefore && timedOut && probes.answers(connection.destination()) ? Result.BLOCKED : Result.UNKNOWN;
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
