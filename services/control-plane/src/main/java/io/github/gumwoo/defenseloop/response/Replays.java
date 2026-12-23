package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.WafAdapter;
import io.github.gumwoo.defenseloop.response.RequestSet.TestRequest;
import io.github.gumwoo.defenseloop.waflog.RequestRules;
import io.github.gumwoo.defenseloop.waflog.RequestRules.Request;
import io.github.gumwoo.defenseloop.waflog.WafLogSource;
import java.io.IOException;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * 요청 세트를 WAF로 보내고, WAF 로그에서 요청마다 결과를 찾는다. 규칙은 docs/design/reverification.md를 따른다.
 *
 * <p>보낼 때마다 요청마다 새 UUID를 시험 ID 앞에 붙인다. 시험 ID 헤더는 누구나 보낼 수 있지만, 이 값은 그 요청을 보내기 전에 알 수 없다. 실행마다 하나만 만들면, 먼저 온 요청을 받은 앱이 나머지 요청의 시험
 * ID까지 알게 된다.
 */
@Component
class Replays {

    /** 세트를 보내는 데 쓰는 최대 시간. 그동안 다른 사건의 작업은 기다린다. */
    private static final Duration SEND_LIMIT = Duration.ofSeconds(45);

    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);

    /** 보내기 시작한 때보다 조금 앞부터 로그를 가져온다. */
    private static final Duration LOG_MARGIN = Duration.ofSeconds(5);

    private static final Logger log = LoggerFactory.getLogger(Replays.class);

    /** @param logged WAF 로그에 남은 결과. 로그가 없거나 같은 시험 ID의 로그가 둘 이상이면 null */
    record Outcome(boolean attack, Request logged) {}

    /**
     * @param age 보내기 시작한 뒤 지난 시간. DB 시계로 잰다
     * @param outcomes 세트 안의 시험 ID마다의 결과
     */
    record Result(Duration age, Map<String, Outcome> outcomes) {

        boolean complete() {
            return missing() == 0;
        }

        long missing() {
            return outcomes.values().stream()
                    .filter(outcome -> outcome.logged() == null)
                    .count();
        }
    }

    private final RequestSet requests;
    private final Map<String, WafLogSource> logsByAsset;
    private final RequestRules requestRules;
    private final JdbcClient jdbc;

    /** 로그를 가져올 곳이 없는 WAF가 있으면 시작하지 않는다. 승인된 대응이 모두 기준을 재지 못해 멈추게 된다. */
    Replays(
            RequestSet requests,
            List<WafAdapter> wafs,
            List<WafLogSource> logs,
            RequestRules requestRules,
            JdbcClient jdbc) {
        this.requests = requests;
        this.logsByAsset = logs.stream().collect(Collectors.toMap(WafLogSource::assetId, Function.identity()));
        this.requestRules = requestRules;
        this.jdbc = jdbc;
        for (WafAdapter waf : wafs) {
            if (!logsByAsset.containsKey(waf.assetId())) {
                throw new IllegalStateException("no WAF log source for " + waf.assetId());
            }
            if (!"http".equals(waf.entryUrl().getScheme()) || waf.entryUrl().getPort() < 0) {
                throw new IllegalStateException("entry URL of " + waf.assetId() + " must be http with a port");
            }
        }
    }

    /**
     * 세트를 차례로 한 번 보낸다. 응답을 받지 못한 요청이 있어도 끝까지 보낸다.
     *
     * @param policyRevisionId 지금 WAF에 켜져 있는 정책
     * @param requireHeld 요청을 보내기 전마다 부른다. 계속 보내면 안 되면 예외를 던진다
     * @return 이번에 보낸 것의 ID
     */
    UUID send(UUID policyRevisionId, WafAdapter waf, Runnable requireHeld) {
        UUID id = jdbc.sql("""
                        INSERT INTO replay (policy_revision_id, request_set_sha256) VALUES (:revision, :sha256) RETURNING id
                        """)
                .param("revision", policyRevisionId)
                .param("sha256", requests.sha256())
                .query(UUID.class)
                .single();
        List<TestRequest> all = requests.requests();
        List<String> testIds = all.stream()
                .map(request -> UUID.randomUUID() + "-" + request.id())
                .toList();
        String[] requestIds = all.stream().map(TestRequest::id).toArray(String[]::new);
        // 보내기 전에 저장한다. 보내는 도중에 앱이 죽어도 이미 보낸 요청의 시험 ID가 남는다.
        jdbc.sql("""
                        INSERT INTO replay_request (replay_id, request_id, test_id, attack)
                        SELECT :id, * FROM unnest(CAST(:requestIds AS text[]), CAST(:testIds AS text[]),
                                                  CAST(:attacks AS boolean[]))
                        """)
                .param("id", id)
                .param("requestIds", requestIds)
                .param("testIds", testIds.toArray(String[]::new))
                .param("attacks", all.stream().map(TestRequest::attack).toArray(Boolean[]::new))
                .update();
        Integer[] statuses = new Integer[all.size()];
        Integer[] durations = new Integer[all.size()];
        IOException failure = null;
        long started = System.nanoTime();
        for (int i = 0; i < all.size(); i++) {
            long before = System.nanoTime();
            if (before - started >= SEND_LIMIT.toNanos()) {
                break;
            }
            requireHeld.run();
            try {
                statuses[i] = RequestSender.send(waf.entryUrl(), all.get(i), testIds.get(i), REQUEST_TIMEOUT);
            } catch (IOException e) {
                failure = e;
            }
            durations[i] =
                    Math.toIntExact(Duration.ofNanos(System.nanoTime() - before).toMillis());
        }
        if (failure != null) {
            log.warn("응답을 받지 못한 재검증 요청이 있다. 실행 {}", id, failure);
        }
        jdbc.sql("""
                        UPDATE replay_request
                        SET status = sent.status, duration_ms = sent.duration_ms
                        FROM unnest(CAST(:requestIds AS text[]), CAST(:statuses AS integer[]),
                                    CAST(:durations AS integer[])) AS sent (request_id, status, duration_ms)
                        WHERE replay_request.replay_id = :id AND replay_request.request_id = sent.request_id
                        """)
                .param("id", id)
                .param("requestIds", requestIds)
                .param("statuses", statuses)
                .param("durations", durations)
                .update();
        return id;
    }

    /** 두 실행이 같은 요청 세트를 보냈는지. 그 사이에 세트가 다른 앱으로 바뀌었으면 시험 ID가 같아도 다른 요청일 수 있다. */
    boolean sameRequests(UUID first, UUID second) {
        return jdbc.sql("SELECT count(DISTINCT request_set_sha256) = 1 FROM replay WHERE id IN (:first, :second)")
                .param("first", first)
                .param("second", second)
                .query(Boolean.class)
                .single();
    }

    /** 로그를 가져와 요청마다 결과를 찾는다. 로그가 늦게 오면 다시 부른다. */
    Result result(UUID id, String assetId) {
        Duration age = jdbc.sql("SELECT extract(epoch FROM now() - started_at) * 1000 FROM replay WHERE id = :id")
                .param("id", id)
                .query((rs, row) -> Duration.ofMillis(rs.getLong(1)))
                .single();
        try {
            logsByAsset.get(assetId).collect(age.plus(LOG_MARGIN));
        } catch (RuntimeException e) {
            log.warn("WAF 로그를 가져오지 못했다. 실행 {}", id, e);
        }
        return new Result(age, outcomes(id));
    }

    /** 저장된 로그에서만 찾는다. */
    Map<String, Outcome> outcomes(UUID id) {
        record Sent(String requestId, String testId, boolean attack) {}
        List<Sent> sent = jdbc.sql("SELECT request_id, test_id, attack FROM replay_request WHERE replay_id = :id")
                .param("id", id)
                .query(Sent.class)
                .list();
        Map<String, List<Request>> logged =
                requestRules.byTestId(sent.stream().map(Sent::testId).toList());
        Map<String, Outcome> outcomes = new HashMap<>();
        for (Sent request : sent) {
            List<Request> events = logged.getOrDefault(request.testId(), List.of());
            outcomes.put(
                    request.requestId(), new Outcome(request.attack(), events.size() == 1 ? events.getFirst() : null));
        }
        return outcomes;
    }
}
