package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import io.github.gumwoo.defenseloop.LoopbackServer;
import io.github.gumwoo.defenseloop.TestcontainersConfiguration;
import io.github.gumwoo.defenseloop.aws.AwsApiException;
import io.github.gumwoo.defenseloop.aws.AwsJsonApi;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** FilterLogEvents만 있는 CloudWatch Logs 흉내에서 로그를 가져온다. nextToken은 다음에 줄 페이지의 번호다. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
class AwsWafLogsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Instant NOW = Instant.parse("2026-12-23T01:00:00Z");

    private final List<String> targets = new CopyOnWriteArrayList<>();
    private final List<JsonNode> requests = new CopyOnWriteArrayList<>();
    private final List<Long> calledAt = new CopyOnWriteArrayList<>();
    /** 페이지마다 든 로그. */
    private final List<List<String>> pages = new CopyOnWriteArrayList<>();

    /** 다음 요청부터 이 오류로 거절한다. */
    private volatile String refusal;

    private Instant now = NOW;

    private final HttpServer api = LoopbackServer.start(exchange -> {
        try (exchange) {
            calledAt.add(System.nanoTime());
            targets.add(exchange.getRequestHeaders().getFirst("X-Amz-Target"));
            JsonNode request = JSON.readTree(exchange.getRequestBody().readAllBytes());
            requests.add(request);
            byte[] body = answer(request.path("nextToken").asString("0")).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(refusal != null ? 400 : 200, body.length);
            exchange.getResponseBody().write(body);
        }
    });

    @Autowired
    WafLogIngest ingest;

    @Autowired
    RequestRules requestRules;

    @AfterEach
    void stop() {
        api.stop(0);
    }

    private String answer(String token) {
        if (refusal != null) {
            return "{\"__type\": \"" + refusal + "\", \"message\": \"refused\"}";
        }
        int page = Integer.parseInt(token);
        var answer = JSON.createObjectNode();
        var events = answer.putArray("events");
        pages.get(page).forEach(message -> events.addObject().put("message", message));
        if (page + 1 < pages.size()) {
            answer.put("nextToken", Integer.toString(page + 1));
        }
        return answer.toString();
    }

    /** 빈 페이지 뒤에도 로그가 있을 수 있다(FilterLogEvents 문서). */
    @Test
    void readsEveryPageEvenAfterAnEmptyOne() {
        String first = testId();
        String second = testId();
        String last = testId();
        pages.add(List.of(record(first, "SQLi_BODY"), record(second, "SQLi_COOKIE")));
        pages.add(List.of());
        pages.add(List.of(record(last, "SQLi_BODY")));

        source(Duration.ofSeconds(30)).collect(Duration.ofSeconds(90));
        source(Duration.ofSeconds(30)).collect(Duration.ofSeconds(90)); // 이미 저장한 것은 건너뛴다.

        assertThat(requestRules.byTestId(List.of(first, second, last)))
                .isEqualTo(Map.of(
                        first, List.of(new RequestRules.Request("ALLOW", "Default_Action", Set.of("SQLi_BODY"))),
                        second, List.of(new RequestRules.Request("ALLOW", "Default_Action", Set.of("SQLi_COOKIE"))),
                        last, List.of(new RequestRules.Request("ALLOW", "Default_Action", Set.of("SQLi_BODY")))));
    }

    /** 한도(계정마다 초당 10번)를 재검증과 나눠 쓴다. 거절되면 다음 주기까지 쉬므로 저장이 빨라도 천천히 부른다. */
    @Test
    void usesNoMoreThanHalfOfTheCallLimit() {
        for (int page = 0; page < 6; page++) {
            pages.add(List.of());
        }

        source(Duration.ofSeconds(30)).collect(Duration.ofSeconds(90));

        assertThat(calledAt).hasSize(6);
        // 첫 호출은 클라이언트를 준비하느라 늦게 도착할 수 있어 둘째부터 잰다. 네 번의 간격이면 800밀리초다.
        assertThat(Duration.ofNanos(calledAt.getLast() - calledAt.get(1))).isGreaterThan(Duration.ofMillis(750));
    }

    /** 다 읽지 못한 쪽은 쉬지 않고 바로 다시 부른다. 그때도 간격을 지켜야 한도의 절반을 넘지 않는다. */
    @Test
    void keepsTheIntervalWhenCalledAgainRightAway() {
        for (int page = 0; page < 5; page++) {
            pages.add(List.of());
        }
        WafLogSource source = source(Duration.ZERO);

        for (int page = 0; page < 4; page++) {
            readOnePage(source, 60);
        }
        source.collect(Duration.ofSeconds(60));

        assertThat(calledAt).hasSize(5);
        assertThat(Duration.ofNanos(calledAt.getLast() - calledAt.get(1))).isGreaterThan(Duration.ofMillis(400));
    }

    /** 이 PC의 시계가 AWS보다 앞서면, 지난 시간만큼만 앞부터 읽어서는 방금 남은 로그를 놓친다. */
    @Test
    void asksForLogsFromBeforeThePeriodInCaseTheClocksDiffer() {
        pages.add(List.of());
        pages.add(List.of());

        source(Duration.ofSeconds(30)).collect(Duration.ofSeconds(90));

        long start = NOW.minusSeconds(90).minus(Duration.ofMinutes(5)).toEpochMilli();
        assertThat(targets).containsOnly("Logs_20140328.FilterLogEvents");
        assertThat(requests)
                .containsExactly(
                        JSON.readTree("{\"logGroupName\": \"aws-waf-logs-lab\", \"startTime\": " + start + "}"),
                        JSON.readTree("{\"logGroupName\": \"aws-waf-logs-lab\", \"startTime\": " + start
                                + ", \"nextToken\": \"1\"}"));
    }

    /**
     * 로그가 많아도 정해 둔 시간에 멈추고, 다시 부르면 이어 읽는다. 늘 처음부터 읽으면, 요청을 많이 보내는 것만으로 재검증이 자기 로그까지 가지 못하게 막을 수 있다.
     */
    @Test
    void continuesFromWhereTheTimeLimitStoppedIt() {
        String first = testId();
        String second = testId();
        pages.add(List.of(record(first, "SQLi_BODY")));
        pages.add(List.of(record(second, "SQLi_BODY")));
        WafLogSource source = source(Duration.ZERO);

        readOnePage(source, 60);
        assertThat(requestRules.byTestId(List.of(first, second))).containsOnlyKeys(first);

        now = NOW.plusSeconds(35);
        source.collect(Duration.ofSeconds(95));
        assertThat(requestRules.byTestId(List.of(first, second))).containsOnlyKeys(first, second);

        // 끝까지 읽었으면 다시 처음부터 읽는다. 앞쪽 시각의 로그가 늦게 올 수 있다.
        readOnePage(source, 95);
        assertThat(requests)
                .extracting(request -> request.path("nextToken").asString(""))
                .containsExactly("", "1", "");
    }

    /** 앞 재검증이 읽다 만 곳에서 이어 읽으면, 그 뒤로 쌓인 로그를 모두 지나야 이번 로그에 닿는다. */
    @Test
    void doesNotContinueAnEarlierReplay() {
        pages.add(List.of());
        pages.add(List.of());
        WafLogSource source = source(Duration.ZERO);

        readOnePage(source, 60);
        now = NOW.plus(Duration.ofHours(1));
        readOnePage(source, 60);

        assertThat(requests.getLast().has("nextToken")).isFalse();
        assertThat(requests.getLast().path("startTime").asLong()
                        - requests.getFirst().path("startTime").asLong())
                .isEqualTo(Duration.ofHours(1).toMillis());
    }

    /** 로그를 늘 읽는 쪽과 재검증은 서로 다른 시각부터 읽는다. 자리를 나누면 한쪽이 부를 때마다 다른 쪽은 처음부터 다시 읽어, 로그가 많으면 끝까지 가지 못한다. */
    @Test
    void newReaderKeepsItsOwnPlace() {
        pages.add(List.of());
        pages.add(List.of());
        pages.add(List.of());
        WafLogSource replay = source(Duration.ZERO);
        WafLogSource watch = replay.newReader();

        readOnePage(replay, 60);
        readOnePage(watch, 1_200);
        readOnePage(replay, 60);
        readOnePage(watch, 1_200);

        assertThat(watch.assetId()).isEqualTo(replay.assetId());
        assertThat(requests)
                .extracting(request -> request.path("nextToken").asString(""))
                .containsExactly("", "", "1", "1");
        assertThat(requests.get(3).path("startTime")).isEqualTo(requests.get(1).path("startTime"));
    }

    /** 토큰이 거절되면 다음에는 처음부터 읽는다. 호출이 몰려 거절됐을 때도 그러면, 로그가 많을 때 끝까지 가지 못한다. */
    @ParameterizedTest
    @CsvSource({"InvalidParameterException, ''", "ThrottlingException, 1"})
    void startsOverOnlyWhenTheTokenIsRefused(String error, String nextToken) {
        pages.add(List.of());
        pages.add(List.of());
        pages.add(List.of());
        WafLogSource source = source(Duration.ZERO);

        readOnePage(source, 60);
        refusal = error;
        assertThatThrownBy(() -> source.collect(Duration.ofSeconds(60))).isInstanceOf(AwsApiException.class);
        refusal = null;
        readOnePage(source, 60);

        assertThat(requests)
                .extracting(request -> request.path("nextToken").asString(""))
                .containsExactly("", "1", nextToken);
    }

    @Test
    void refusedRequestIsNotAnEmptyLog() {
        refusal = "ThrottlingException";

        assertThatThrownBy(() -> source(Duration.ofSeconds(30)).collect(Duration.ofSeconds(1)))
                .isInstanceOfSatisfying(
                        AwsApiException.class, e -> assertThat(e.code()).isEqualTo("ThrottlingException"));
    }

    /** 시간 제한이 0인 소스는 한 페이지만 읽고 다 읽지 못했다고 알린다. */
    private static void readOnePage(WafLogSource source, int seconds) {
        assertThatThrownBy(() -> source.collect(Duration.ofSeconds(seconds)))
                .isInstanceOf(WafLogUnfinishedException.class);
    }

    private WafLogSource source(Duration timeLimit) {
        AwsJsonApi logs = new AwsJsonApi(
                URI.create("http://localhost:" + api.getAddress().getPort() + "/"),
                "logs",
                "Logs_20140328",
                "ap-northeast-2",
                StaticCredentialsProvider.create(AwsBasicCredentials.create("AKIDEXAMPLE", "secret-value")));
        InstantSource clock = () -> now;
        return new AwsWafLogs("asset-aws", logs, "aws-waf-logs-lab", timeLimit, clock, ingest);
    }

    private static String testId() {
        return "aws-logs-" + UUID.randomUUID();
    }

    /** 규칙 하나가 관측으로 걸리고 통과한 요청의 기록. */
    private static String record(String testId, String ruleId) {
        return """
                {"timestamp": 1, "action": "ALLOW", "terminatingRuleId": "Default_Action", \
                "terminatingRuleType": "REGULAR", "ruleGroupList": [{"ruleGroupId": "AWS#AWSManagedRulesSQLiRuleSet", \
                "nonTerminatingMatchingRules": [{"ruleId": "%s", "action": "COUNT", "overriddenAction": "BLOCK"}]}], \
                "httpRequest": {"headers": [{"name": "x-defenseloop-test-id", "value": "%s"}]}}""".formatted(ruleId, testId);
    }
}
