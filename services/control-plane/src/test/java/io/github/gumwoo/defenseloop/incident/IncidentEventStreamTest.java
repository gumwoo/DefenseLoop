package io.github.gumwoo.defenseloop.incident;

import static io.github.gumwoo.defenseloop.incident.IncidentState.*;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.audit.AuditPosition;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContext;
import org.springframework.context.SmartLifecycle;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

/** 실제 HTTP로 연결해 SSE 형식 그대로 읽는다. 주기는 테스트가 빨리 끝나도록 줄였다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
            "defenseloop.incident-events.poll-interval=100ms",
            "defenseloop.incident-events.heartbeat-interval=500ms"
        })
class IncidentEventStreamTest {

    private static final String ACTOR = "user:test";

    /** SSE 이벤트 하나. 주석 줄이면 comment만 채운다. */
    record Event(String id, String name, String data, String comment) {}

    @LocalServerPort
    int port;

    @Autowired
    IncidentTransitions transitions;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    IncidentEventStream stream;

    @Autowired
    ApplicationContext context;

    private final HttpClient http = HttpClient.newHttpClient();
    private final List<Connection> connections = new ArrayList<>();

    @AfterEach
    void closeConnections() {
        connections.forEach(Connection::close);
    }

    @Test
    void firstEventIsReadyWithTheStartPositionAsItsId() throws Exception {
        Connection connection = connect(null);

        Event ready = connection.next(e -> e.comment() == null);
        assertThat(ready.name()).isEqualTo("ready");
        assertThat(AuditPosition.parse(ready.id())).isNotNull();
        assertThat(ready.data()).isEqualTo(ready.id());
    }

    @Test
    void transitionsAppliedAfterConnectingAreSent() throws Exception {
        Connection connection = connect(null);
        connection.next(e -> "ready".equals(e.name()));
        UUID incident = insertIncident();

        transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "triage done");

        Event event = connection.next(e -> e.data() != null && e.data().contains(incident.toString()));
        assertThat(event.name()).isEqualTo("incident-transition");
        assertThat(AuditPosition.parse(event.id())).isNotNull();
        assertThat(event.data())
                .contains("\"incidentId\":\"" + incident + "\"")
                .contains("\"fromState\":\"DETECTED\"")
                .contains("\"toState\":\"TRIAGED\"")
                .contains("\"actor\":\"" + ACTOR + "\"")
                .contains("\"reason\":\"triage done\"")
                .containsPattern("\"sequence\":\\d+")
                .containsPattern("\"occurredAt\":\"\\d{4}-\\d{2}-\\d{2}T[^\"]+Z\"");
    }

    @Test
    void reconnectingWithLastEventIdSendsWhatWasMissedAndNothingBefore() throws Exception {
        Connection first = connect(null);
        String readyId = first.next(e -> "ready".equals(e.name())).id();
        first.close();
        UUID incident = insertIncident();

        // 연결이 없는 동안 두 번 옮긴다.
        transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "first");
        transitions.transition(incident, TRIAGED, PROPOSED, ACTOR, "second");

        Connection resumed = connect(readyId);
        Event missedFirst = resumed.next(e -> e.data() != null && e.data().contains(incident.toString()));
        assertThat(missedFirst.data()).contains("\"reason\":\"first\"");
        Event missedSecond = resumed.next(e -> e.data() != null && e.data().contains(incident.toString()));
        assertThat(missedSecond.data()).contains("\"reason\":\"second\"");

        // 마지막으로 받은 ID로 다시 연결하면 그 뒤의 전이만 받는다.
        resumed.close();
        Connection again = connect(missedFirst.id());
        Event next = again.next(e -> e.data() != null && e.data().contains(incident.toString()));
        assertThat(next.data()).contains("\"reason\":\"second\"");
        assertThat(sequence(missedSecond)).isGreaterThan(sequence(missedFirst));
    }

    @Test
    void lastEventIdCanBeSentAsAQueryParameterButTheHeaderWins() throws Exception {
        Connection first = connect(null);
        String readyId = first.next(e -> "ready".equals(e.name())).id();
        UUID incident = insertIncident();
        transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "first");
        Event firstTransition = first.next(e -> e.data() != null && e.data().contains(incident.toString()));
        first.close();

        // EventSource를 새로 만들면 헤더를 넣을 수 없다. 쿼리 파라미터로 이어 받는다.
        Connection byQuery = connect(null, readyId);
        assertThat(byQuery.next(e -> e.data() != null && e.data().contains(incident.toString()))
                        .data())
                .contains("\"reason\":\"first\"");

        // 자동 재연결 때는 헤더가 더 최신이다. 둘 다 있으면 헤더 뒤부터 보낸다.
        Connection both = connect(firstTransition.id(), readyId);
        transitions.transition(incident, TRIAGED, PROPOSED, ACTOR, "second");
        assertThat(both.next(e -> e.data() != null && e.data().contains(incident.toString()))
                        .data())
                .contains("\"reason\":\"second\"");
    }

    @Test
    void transitionsOfOneIncidentMayArriveOutOfOrderButTheSequenceDoesNot() throws Exception {
        Connection connection = connect(null);
        connection.next(e -> "ready".equals(e.name()));
        UUID incident = insertIncident();

        // later는 트랜잭션 ID를 먼저 받고(작업 lease 확인 UPDATE 같은 다른 쓰기), earlier의 전이가 커밋된 뒤에 다음 전이를 한다.
        CountDownLatch hasTxId = new CountDownLatch(1);
        CountDownLatch earlierCommitted = new CountDownLatch(1);
        Thread later = Thread.ofVirtual()
                .start(() -> transaction.executeWithoutResult(status -> {
                    jdbc.sql("SELECT pg_current_xact_id()").query().singleValue();
                    hasTxId.countDown();
                    await(earlierCommitted);
                    transitions.transition(incident, TRIAGED, PROPOSED, ACTOR, "second");
                }));
        assertThat(hasTxId.await(10, SECONDS)).isTrue();
        transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "first");
        earlierCommitted.countDown();
        later.join(Duration.ofSeconds(10));

        // 스트림은 트랜잭션 ID 순이라 두 번째 전이가 먼저 온다. sequence는 전이 순서를 따른다.
        Event arrivedFirst = connection.next(e -> e.data() != null && e.data().contains(incident.toString()));
        Event arrivedSecond = connection.next(e -> e.data() != null && e.data().contains(incident.toString()));
        assertThat(arrivedFirst.data()).contains("\"reason\":\"second\"");
        assertThat(arrivedSecond.data()).contains("\"reason\":\"first\"");
        assertThat(sequence(arrivedSecond)).isLessThan(sequence(arrivedFirst));
    }

    @Test
    void stopsBeforeTheWebServersGracefulShutdown() {
        // phase가 큰 쪽이 먼저 멈춘다. 열린 스트림을 먼저 끝내야 graceful shutdown이 그 요청을 기다리지 않는다.
        SmartLifecycle graceful = context.getBean("webServerGracefulShutdown", SmartLifecycle.class);
        assertThat(stream.getPhase()).isGreaterThan(graceful.getPhase());
    }

    @Test
    void heartbeatsContinueWhileReadsFailAndTransitionsResumeAfterwards() throws Exception {
        Connection connection = connect(null);
        connection.next(e -> "ready".equals(e.name()));
        UUID incident = insertIncident();

        jdbc.sql("ALTER TABLE audit_log RENAME TO audit_log_away").update();
        try {
            // 읽기가 실패하는 동안에도 heartbeat(테스트에서 500ms)가 나가야 한다. 앞의 heartbeat가 아니라 이름을 바꾼 뒤의 것을 본다.
            Thread.sleep(600);
            connection.drain();
            connection.next(e -> e.comment() != null);
        } finally {
            jdbc.sql("ALTER TABLE audit_log_away RENAME TO audit_log").update();
        }

        transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "after recovery");
        assertThat(connection
                        .next(e -> e.data() != null && e.data().contains(incident.toString()))
                        .data())
                .contains("\"reason\":\"after recovery\"");
    }

    @Test
    void aDisconnectedClientIsRemoved() throws Exception {
        // 앞 테스트가 닫은 연결도 서버는 다음 heartbeat를 보내다 실패해야 알아챈다. 그것들이 정리될 때까지 기다린다.
        awaitSubscribers(0);
        Connection connection = connect(null);
        connection.next(e -> "ready".equals(e.name()));
        awaitSubscribers(1);

        connection.close();

        // heartbeat(테스트에서 500ms)를 보내다 실패하면 정리된다.
        awaitSubscribers(0);
    }

    @Test
    void aPositionFromTheFutureStartsFromNow() throws Exception {
        String future = "9223372036854775807-0";
        Connection connection = connect(future);

        Event ready = connection.next(e -> "ready".equals(e.name()));
        assertThat(ready.id()).isNotEqualTo(future).isEqualTo(ready.data());
        UUID incident = insertIncident();
        transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "after reset");
        assertThat(connection
                        .next(e -> e.data() != null && e.data().contains(incident.toString()))
                        .data())
                .contains("\"reason\":\"after reset\"");
    }

    @Test
    void longBacklogsAreSentInOrderAndOtherAuditActionsAreSkipped() throws Exception {
        Connection connection = connect(null);
        connection.next(e -> "ready".equals(e.name()));
        UUID incident = insertIncident();

        // 한 번에 읽는 개수(100)를 넘긴다. 전이가 아닌 기록은 보내지 않는다.
        transaction.executeWithoutResult(status -> {
            insertAudit(incident, "OTHER_ACTION", "skipped");
            for (int i = 0; i < 150; i++) {
                insertAudit(incident, IncidentTransitions.ACTION, "n" + i);
            }
        });

        for (int i = 0; i < 150; i++) {
            Event event = connection.next(e -> e.data() != null && e.data().contains(incident.toString()));
            assertThat(event.data()).contains("\"reason\":\"n" + i + "\"");
        }
    }

    @Test
    void stoppingEndsOpenStreamsAndNewConnectionsAreClosedUntilRestarted() throws Exception {
        Connection open = connect(null);
        open.next(e -> "ready".equals(e.name()));
        try {
            stream.stop();
            assertThat(open.ended.await(5, SECONDS)).isTrue();

            Connection whileStopped = connect(null);
            whileStopped.next(e -> "ready".equals(e.name()));
            assertThat(whileStopped.ended.await(5, SECONDS)).isTrue();
        } finally {
            stream.start();
        }

        Connection afterRestart = connect(null);
        afterRestart.next(e -> "ready".equals(e.name()));
        UUID incident = insertIncident();
        transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "after restart");
        assertThat(afterRestart.next(e -> e.data() != null && e.data().contains(incident.toString())))
                .isNotNull();
    }

    @Test
    void rolledBackTransitionsAreNotSent() throws Exception {
        Connection connection = connect(null);
        connection.next(e -> "ready".equals(e.name()));
        UUID incident = insertIncident();

        transaction.executeWithoutResult(status -> {
            transitions.transition(incident, DETECTED, TRIAGED, ACTOR, "rolled back");
            status.setRollbackOnly();
        });
        transitions.transition(incident, DETECTED, MANUAL_REQUIRED, ACTOR, "kept");

        Event event = connection.next(e -> e.data() != null && e.data().contains(incident.toString()));
        assertThat(event.data()).contains("\"reason\":\"kept\"");
    }

    @Test
    void heartbeatIsSentWhileIdle() throws Exception {
        Connection connection = connect(null);

        Event heartbeat = connection.next(e -> e.comment() != null);
        assertThat(heartbeat.comment()).isEqualTo("heartbeat");
    }

    @Test
    void malformedLastEventIdIsRejected() throws Exception {
        HttpResponse<String> response = http.send(request("not-a-position").build(), BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(400);
    }

    private UUID insertIncident() {
        return jdbc.sql("INSERT INTO incident (dedup_key, title) VALUES (?, 'test') RETURNING id")
                .param(UUID.randomUUID().toString())
                .query(UUID.class)
                .single();
    }

    private void insertAudit(UUID incident, String action, String reason) {
        jdbc.sql("""
                        INSERT INTO audit_log (actor, action, subject_type, subject_id, from_state, to_state, reason)
                        VALUES (:actor, :action, 'incident', :incident, 'DETECTED', 'TRIAGED', :reason)
                        """)
                .param("actor", ACTOR)
                .param("action", action)
                .param("incident", incident.toString())
                .param("reason", reason)
                .update();
    }

    private void awaitSubscribers(int expected) throws InterruptedException {
        long deadline = System.nanoTime() + SECONDS.toNanos(10);
        while (stream.subscriberCount() != expected && System.nanoTime() < deadline) {
            Thread.sleep(50);
        }
        assertThat(stream.subscriberCount()).isEqualTo(expected);
    }

    private static void await(CountDownLatch latch) {
        try {
            assertThat(latch.await(10, SECONDS)).isTrue();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static long sequence(Event event) {
        Matcher matcher = Pattern.compile("\"sequence\":(\\d+)").matcher(event.data());
        assertThat(matcher.find()).isTrue();
        return Long.parseLong(matcher.group(1));
    }

    private HttpRequest.Builder request(String lastEventId) {
        return request(lastEventId, null);
    }

    private HttpRequest.Builder request(String header, String query) {
        String uri =
                "http://localhost:" + port + "/api/incidents/events" + (query == null ? "" : "?lastEventId=" + query);
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(uri))
                .header("Accept", "text/event-stream")
                .timeout(Duration.ofSeconds(10));
        if (header != null) {
            builder.header("Last-Event-ID", header);
        }
        return builder;
    }

    private Connection connect(String lastEventId) throws IOException, InterruptedException {
        return connect(lastEventId, null);
    }

    private Connection connect(String header, String query) throws IOException, InterruptedException {
        HttpResponse<Stream<String>> response = http.send(request(header, query).build(), BodyHandlers.ofLines());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Content-Type"))
                .hasValueSatisfying(type -> assertThat(type).startsWith("text/event-stream"));
        Connection connection = new Connection(response.body());
        connections.add(connection);
        return connection;
    }

    /** 응답 본문을 별도 스레드에서 읽어 이벤트 단위로 큐에 넣는다. */
    private static final class Connection {
        private final Stream<String> lines;
        private final BlockingQueue<Event> events = new LinkedBlockingQueue<>();
        private final CountDownLatch ended = new CountDownLatch(1);

        Connection(Stream<String> lines) {
            this.lines = lines;
            Thread.ofVirtual().start(this::read);
        }

        private void read() {
            String id = null;
            String name = null;
            StringBuilder data = null;
            try {
                for (String line : (Iterable<String>) lines::iterator) {
                    if (line.isEmpty()) {
                        if (data != null) {
                            events.add(new Event(id, name, data.toString(), null));
                        }
                        id = null;
                        name = null;
                        data = null;
                    } else if (line.startsWith(":")) {
                        events.add(new Event(null, null, null, value(line, 1)));
                    } else if (line.startsWith("id:")) {
                        id = value(line, 3);
                    } else if (line.startsWith("event:")) {
                        name = value(line, 6);
                    } else if (line.startsWith("data:")) {
                        data = data == null ? new StringBuilder() : data.append('\n');
                        data.append(value(line, 5));
                    }
                }
            } catch (RuntimeException e) {
                // 테스트가 연결을 닫으면 읽기가 예외로 끝난다.
            } finally {
                ended.countDown();
            }
        }

        private static String value(String line, int start) {
            return line.startsWith(" ", start) ? line.substring(start + 1) : line.substring(start);
        }

        /** 조건에 맞는 이벤트가 올 때까지 앞의 이벤트를 버리며 최대 10초 기다린다. */
        Event next(Predicate<Event> condition) throws InterruptedException {
            long deadline = System.nanoTime() + SECONDS.toNanos(10);
            while (true) {
                long left = deadline - System.nanoTime();
                Event event = left > 0 ? events.poll(left, TimeUnit.NANOSECONDS) : null;
                if (event == null) {
                    throw new AssertionError("no matching SSE event within 10 seconds");
                }
                if (condition.test(event)) {
                    return event;
                }
            }
        }

        /** 지금까지 받은 이벤트를 버린다. */
        void drain() {
            events.clear();
        }

        void close() {
            lines.close();
        }
    }
}
