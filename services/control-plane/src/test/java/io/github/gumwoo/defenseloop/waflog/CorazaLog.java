package io.github.gumwoo.defenseloop.waflog;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.core.io.ClassPathResource;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 테스트에 넣을 Coraza 감사 로그. */
public final class CorazaLog {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Path MEASURED = Path.of("../../experiments/probe-coraza-policy-reload/results/requests.jsonl");

    /**
     * 요청 세트를 실제 Coraza에 보내 잰 기록. 메서드와 주소는 그때 보낸 요청 세트에서 읽는다.
     *
     * @param testId 요청 세트의 시험 ID. 공격은 attack-으로 시작한다
     */
    public record Measured(String testId, boolean blocked, String method, String uri, String[] rules) {}

    private CorazaLog() {}

    /** 로그 한 줄. 막혔으면 rules의 마지막이 막은 규칙이다. */
    public static String line(Instant at, boolean blocked, String method, String uri, String testId, String... rules) {
        return lineFrom("192.0.2.1", at, blocked, method, uri, testId, rules);
    }

    public static String lineFrom(
            String clientIp, Instant at, boolean blocked, String method, String uri, String testId, String... rules) {
        List<Map<String, String>> messages = new ArrayList<>();
        for (int i = 0; i < rules.length; i++) {
            boolean stopped = blocked && i == rules.length - 1;
            messages.add(Map.of(
                    "error_message",
                    "[client \"%s\"] Coraza: %s [id \"%s\"]"
                            .formatted(clientIp, stopped ? "Access denied" : "Warning", rules[i])));
        }
        return JSON.writeValueAsString(Map.of(
                "transaction",
                Map.of(
                        "id",
                        UUID.randomUUID().toString(),
                        "unix_timestamp",
                        at.getEpochSecond() * 1_000_000_000 + at.getNano(),
                        "is_interrupted",
                        blocked,
                        "client_ip",
                        clientIp,
                        "request",
                        Map.of(
                                "method",
                                method,
                                "uri",
                                uri,
                                "headers",
                                testId == null ? Map.of() : Map.of("x-defenseloop-test-id", List.of(testId)))),
                "messages",
                messages));
    }

    /** @param payload 토큰의 가운데 조각에 넣을 글자. 서명은 지어낸 것이다 */
    public static String bearer(String payload) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return "Bearer "
                + Stream.of("{\"typ\":\"JWT\",\"alg\":\"RS256\"}", payload, "signature")
                        .map(part -> encoder.encodeToString(part.getBytes(StandardCharsets.UTF_8)))
                        .collect(Collectors.joining("."));
    }

    /** 토큰을 넣어 보낸, 막히지 않은 요청의 로그 한 줄. */
    public static String withToken(String clientIp, Instant at, String uri, String authorization, int status) {
        return JSON.writeValueAsString(Map.of(
                "transaction",
                Map.of(
                        "id",
                        UUID.randomUUID().toString(),
                        "unix_timestamp",
                        at.getEpochSecond() * 1_000_000_000 + at.getNano(),
                        "is_interrupted",
                        false,
                        "client_ip",
                        clientIp,
                        "request",
                        Map.of("method", "GET", "uri", uri, "headers", Map.of("authorization", List.of(authorization))),
                        "response",
                        Map.of("status", status))));
    }

    /** 토큰에서 계정 번호({@code data.id})를 읽는 수집기. 앱에서는 로그를 읽을 곳을 설정해야 계정을 읽는다. */
    public static WafLogIngest readingAccounts(BeanFactory app) {
        AccountTokens tokens = new AccountTokens("test-account-key-0123456789", "data.id");
        return new WafLogIngest(
                app.getBean(WafEventStore.class),
                new StaticListableBeanFactory(Map.of("tokens", tokens)).getBeanProvider(AccountTokens.class));
    }

    /** @param run 모든 규칙이 관측이면 observe, 24개를 차단으로 올렸으면 block */
    public static List<Measured> measured(String run) {
        Map<String, JsonNode> inputs = new HashMap<>();
        try (Stream<String> lines = Files.lines(MEASURED)) {
            for (String file : List.of("benign-flow", "hard-negative", "attack")) {
                try (InputStream yaml = new ClassPathResource("requests/" + file + ".yaml").getInputStream()) {
                    for (JsonNode test : JSON.valueToTree(new Yaml().load(yaml)).path("tests")) {
                        JsonNode input = test.at("/stages/0/input");
                        inputs.put(input.at("/headers/X-DefenseLoop-Test-Id").asString(), input);
                    }
                }
            }
            return lines.map(JSON::readTree)
                    .filter(row -> row.path("run").asString().equals(run))
                    .map(row -> {
                        String testId = row.path("testId").asString();
                        JsonNode input = inputs.get(testId);
                        return new Measured(
                                testId,
                                row.path("blocked").asBoolean(),
                                input.path("method").asString(),
                                input.path("uri").asString(),
                                row.path("rules")
                                        .valueStream()
                                        .map(JsonNode::asString)
                                        .toArray(String[]::new));
                    })
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** 부를 때마다 지금까지의 로그를 모두 넣는 소스. */
    public static WafLogSource source(String assetId, Supplier<String> log, WafLogIngest ingest) {
        return new WafLogSource() {
            @Override
            public String assetId() {
                return assetId;
            }

            @Override
            public WafLogFormat format() {
                return WafLogFormat.CORAZA_AUDIT_JSON;
            }

            @Override
            public Duration maxDelay() {
                return Duration.ofMinutes(1);
            }

            @Override
            public void collect(Duration period) {
                try {
                    ingest.ingest(format(), new BufferedReader(new StringReader(log.get())));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        };
    }
}
