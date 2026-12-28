package io.github.gumwoo.defenseloop.validation;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.validation.ValidationContext.TargetAsset;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.io.ClassPathResource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 대응을 고르는 것이 정답인 사건에서, 정답 그대로 답하면 검증기를 통과하는지 본다. 거절되는 정답으로 학습하면 모델의 대응 제안이 모두 사람에게 간다.
 *
 * <p>고정 테스트와 hold-out은 거절된 것이 있는지만 알린다. 사건과 건수는 보이지 않는다. WAF 로그로 거절하는 규칙은 analysis의 RuleAnalysisTest가 본다.
 */
class GoldenAnswerTest {

    private static final Path GOLDEN = Path.of("../../eval/golden-v1");
    private static final Set<String> VISIBLE = Set.of("validation", "train");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @ParameterizedTest
    @ValueSource(strings = {"main", "app"})
    void anAnswerThatChoosesAResponseIsAccepted(String set) throws IOException {
        PlanValidator validator = new PlanValidator(allowedTemplates());
        Set<String> chosen = new HashSet<>();
        List<String> rejected = new ArrayList<>();
        boolean hiddenRejected = false;
        for (String line : Files.readAllLines(GOLDEN.resolve(set).resolve("incidents.jsonl"))) {
            JsonNode incident = JSON.readTree(line);
            String template = incident.get("templateIds").get(0).asString();
            if (Set.of(ResponseTemplate.MANUAL_REQUIRED, ResponseTemplate.NO_ACTION)
                    .contains(template)) {
                continue;
            }
            boolean visible = VISIBLE.contains(incident.get("split").asString());
            if (visible) {
                chosen.add(template);
            }
            if (validator.validate(answer(incident, template), context(incident))
                    instanceof ValidationResult.Rejected refusal) {
                if (visible) {
                    rejected.add(incident.get("incidentId").asString() + " " + refusal.violations());
                } else {
                    hiddenRejected = true;
                }
            }
        }

        assertThat(chosen).containsExactlyInAnyOrder("waf-rule-block-v1", "waf-rule-count-v1");
        assertThat(rejected).as("검증기가 거절하는 정답").isEmpty();
        assertThat(hiddenRejected).as("고정 테스트나 hold-out에 거절되는 정답이 있음").isFalse();
    }

    /** 서버가 쓰는 허용 목록(policies/response-templates.yaml). */
    static List<ResponseTemplate> allowedTemplates() throws IOException {
        var sources = new YamlPropertySourceLoader()
                .load("templates", new ClassPathResource("policies/response-templates.yaml"));
        return new Binder(ConfigurationPropertySources.from(sources))
                .bind("defenseloop.validation", ValidationConfiguration.Properties.class)
                .get()
                .templates();
    }

    private static String answer(JsonNode incident, String template) {
        List<Map<String, Object>> findings = incident.get("findings").properties().stream()
                .map(finding -> Map.<String, Object>of(
                        "field", finding.getKey(),
                        "value", finding.getValue(),
                        "evidenceIds", incident.get("evidenceIds")))
                .toList();
        return JSON.writeValueAsString(Map.of(
                "incidentId", incident.get("incidentId"),
                "incidentType", incident.get("incidentType"),
                "riskLevel", incident.get("riskLevel"),
                "findings", findings,
                "templateId", template,
                "impactScope", incident.get("impactScope")));
    }

    private static ValidationContext context(JsonNode incident) {
        Set<String> evidenceIds = new HashSet<>();
        incident.get("evidenceIds").forEach(id -> evidenceIds.add(id.asString()));
        return new ValidationContext(
                incident.get("incidentId").asString(),
                evidenceIds,
                Set.of("WAF_LOG"),
                Set.of("asset-juice-shop", "asset-web-acl"),
                new TargetAsset("asset-web-acl", "WAF_WEB_ACL"),
                false);
    }
}
