package io.github.gumwoo.defenseloop.analysis;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 규칙으로 하는 분석(A2)을 정답 세트의 사건에 돌려, 채점기가 읽는 결과 파일을 쓴다(just eval-rules). 답은 화면에 내지 않는다.
 *
 * <p>환경 변수: DEFENSELOOP_EVAL_GOLDEN(정답 세트 폴더), DEFENSELOOP_EVAL_SPLIT(분할), DEFENSELOOP_EVAL_RESULTS(결과 파일). 경로는 절대 경로다.
 */
@EnabledIfEnvironmentVariable(named = "DEFENSELOOP_EVAL_RESULTS", matches = ".+")
class RuleBaselineRunTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test
    void writeAnswers() throws IOException {
        Path golden = Path.of(System.getenv("DEFENSELOOP_EVAL_GOLDEN"));
        String split = System.getenv("DEFENSELOOP_EVAL_SPLIT");
        Map<String, IncidentEvidence.Item> evidence = new HashMap<>();
        for (String line : Files.readAllLines(golden.resolve("evidence.jsonl"))) {
            IncidentEvidence.Item item = JSON.readValue(line, IncidentEvidence.Item.class);
            evidence.put(item.id(), item);
        }

        List<String> results = new ArrayList<>();
        for (String line : Files.readAllLines(golden.resolve("incidents.jsonl"))) {
            JsonNode incident = JSON.readTree(line);
            if (!incident.get("split").asString().equals(split)) {
                continue;
            }
            String id = incident.get("incidentId").asString();
            List<IncidentEvidence.Item> given = incident.get("evidenceIds")
                    .valueStream()
                    .map(evidenceId -> evidence.get(evidenceId.asString()))
                    .toList();
            // 공격받은 자산은 운영에서 WAF 설정(app-asset-id)으로 정해진다. 정답에서 읽지 않는다.
            RuleAnalysis.Answer answer = RuleAnalysis.of(UUID.fromString(id), "asset-juice-shop", given);
            ObjectNode result = JSON.createObjectNode();
            result.put("incidentId", id);
            result.put("output", JSON.writeValueAsString(answer.result()));
            results.add(JSON.writeValueAsString(result));
        }
        Files.writeString(Path.of(System.getenv("DEFENSELOOP_EVAL_RESULTS")), String.join("\n", results) + "\n");
    }
}
