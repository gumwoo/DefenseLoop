package io.github.gumwoo.defenseloop.validation;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.validation.ValidationContext.TargetAsset;
import io.github.gumwoo.defenseloop.validation.Violation.Code;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 학습 레코드의 답을 모델이 그대로 내면 검증기가 받아들이는지 본다. 거절되는 답으로 학습하면 모델의 대응 제안이 모두 사람에게 간다.
 *
 * <p>레코드는 training/build_records.py가 만든다. WAF 로그로 거절하는 규칙은 analysis의 RuleAnalysisTest가 본다.
 */
class TrainingAnswerTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @ParameterizedTest
    @ValueSource(strings = {"s1-v2", "s1-v3"})
    void everyAnswerIsAcceptedOrLeftToAPersonAsItSays(String version) throws IOException {
        PlanValidator validator = new PlanValidator(GoldenAnswerTest.allowedTemplates());
        List<String> unexpected = new ArrayList<>();
        List<String> records = Files.readAllLines(Path.of("../../training", version, "records.jsonl"));
        for (String line : records) {
            JsonNode record = JSON.readTree(line);
            JsonNode answer = record.get("answer");
            List<Code> codes = switch (validator.validate(JSON.writeValueAsString(answer), context(record))) {
                case ValidationResult.Valid valid -> List.of();
                case ValidationResult.Rejected rejected ->
                    rejected.violations().stream().map(Violation::code).toList();
            };
            List<Code> expected = switch (answer.get("templateId").asString()) {
                case ResponseTemplate.MANUAL_REQUIRED -> List.of(Code.MANUAL_REQUIRED_SELECTED);
                case ResponseTemplate.NO_ACTION -> List.of(Code.NO_ACTION_SELECTED);
                default -> List.of();
            };
            if (!codes.equals(expected)) {
                unexpected.add(answer.get("incidentId").asString() + " " + codes);
            }
        }

        assertThat(records).isNotEmpty();
        assertThat(unexpected).as("검증기의 판정이 답과 다른 레코드").isEmpty();
    }

    /** 근거는 모델에게 준 것만 인정한다. 자산은 서버처럼 등록된 것이면 된다. */
    private static ValidationContext context(JsonNode record) {
        Set<String> evidenceIds = new HashSet<>();
        record.get("request")
                .get("evidence")
                .forEach(item -> evidenceIds.add(item.get("id").asString()));
        return new ValidationContext(
                record.get("request").get("incidentId").asString(),
                evidenceIds,
                Set.of("WAF_LOG"),
                Set.of("asset-juice-shop", "asset-web-acl"),
                new TargetAsset("asset-web-acl", "WAF_WEB_ACL"),
                false);
    }
}
