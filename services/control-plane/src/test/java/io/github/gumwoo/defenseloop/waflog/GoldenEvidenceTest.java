package io.github.gumwoo.defenseloop.waflog;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 평가 정답 세트와 학습 레코드의 근거가, 이 서버가 같은 로그로 사건에 붙이는 근거와 같은지 본다. 근거는 eval/build_golden.py가 만든다.
 *
 * <p>정답 세트에는 고정 테스트가 들어 있으므로 실패해도 어느 근거인지만 알리고 내용은 보이지 않는다.
 */
class GoldenEvidenceTest {

    private static final Path EVIDENCE = Path.of("../../eval/golden-v1/main/evidence.jsonl");
    private static final Path RECORDS = Path.of("../../experiments/run-eval-v1-local/results");
    private static final Path TRAINING_RECORDS = Path.of("../../experiments/run-train-v1-local/results");
    private static final Path NEW_TYPE_RECORDS = Path.of("../../experiments/run-types-v1-local/results");
    private static final Path PAIR_RECORDS = Path.of("../../experiments/run-pairs-v1-local/results");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test
    void evidenceIsWhatTheServerWouldAttach() throws IOException {
        Map<JsonNode, Integer> expected = new HashMap<>();
        CorazaAuditLogParser parser = new CorazaAuditLogParser(authorization -> null);
        for (String run : List.of("observe", "block")) {
            for (String split : List.of("test", "validation", "holdout", "train")) {
                for (String line :
                        Files.readAllLines(RECORDS.resolve(run).resolve(split).resolve("audit.jsonl"))) {
                    expected.merge(content(parser.parse(line).orElseThrow()), 1, Integer::sum);
                }
            }
        }

        List<String> different = new ArrayList<>();
        for (String line : Files.readAllLines(EVIDENCE)) {
            JsonNode item = JSON.readTree(line);
            if (!expected.containsKey(JSON.readTree(item.get("content").asString()))) {
                different.add(item.get("id").asString());
            }
        }

        assertThat(different).as("서버가 만드는 근거와 다른 것").isEmpty();
    }

    /** 학습 레코드는 시각만 바꿔 적는다. 나머지는 서버가 붙이는 것과 같아야 한다. */
    @ParameterizedTest
    @ValueSource(strings = {"s1-v2", "s1-v3", "s1-v4"})
    void trainingInputIsWhatTheServerWouldAttach(String version) throws IOException {
        Set<JsonNode> expected = new HashSet<>();
        CorazaAuditLogParser parser = new CorazaAuditLogParser(authorization -> null);
        for (String run : List.of("observe", "block")) {
            for (Path folder : List.of(
                    RECORDS.resolve(run).resolve("train"),
                    TRAINING_RECORDS.resolve(run).resolve("train-v1"),
                    NEW_TYPE_RECORDS.resolve(run).resolve("types-v1-train"),
                    PAIR_RECORDS.resolve(run).resolve("pairs-v1-train"))) {
                for (String line : Files.readAllLines(folder.resolve("audit.jsonl"))) {
                    expected.add(withoutTime(content(parser.parse(line).orElseThrow())));
                }
            }
        }

        List<String> different = new ArrayList<>();
        List<String> records = Files.readAllLines(Path.of("../../training", version, "records.jsonl"));
        for (String line : records) {
            JsonNode request = JSON.readTree(line).get("request");
            for (JsonNode item : request.get("evidence")) {
                if (!expected.contains(
                        withoutTime(JSON.readTree(item.get("content").asString())))) {
                    different.add(request.get("incidentId").asString());
                }
            }
        }

        assertThat(records).isNotEmpty();
        assertThat(different).as("서버가 만드는 근거와 다른 학습 입력").isEmpty();
    }

    private static JsonNode withoutTime(JsonNode content) {
        return ((ObjectNode) content).without("occurredAt");
    }

    /** detection의 WafIncidents가 근거로 적는 값. */
    private static JsonNode content(WafEvent event) {
        Map<String, Object> content = new HashMap<>();
        content.put("occurredAt", event.occurredAt().truncatedTo(ChronoUnit.MICROS));
        content.put("method", event.request().method());
        content.put("path", event.request().path());
        content.put("query", event.request().query());
        content.put("action", event.action());
        content.put("stoppedBy", event.terminatingRuleId());
        content.put(
                "matchedRules",
                event.matchedRules().stream()
                        .map(WafEvent.MatchedRule::ruleId)
                        .distinct()
                        .sorted()
                        .toList());
        content.put("matchedData", event.matchedData());
        return JSON.readTree(JSON.writeValueAsString(content));
    }
}
