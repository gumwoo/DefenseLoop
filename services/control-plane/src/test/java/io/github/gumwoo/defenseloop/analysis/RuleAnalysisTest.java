package io.github.gumwoo.defenseloop.analysis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.IncidentType;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.RiskLevel;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.Uncertainty;
import io.github.gumwoo.defenseloop.contract.Finding;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence.Item;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 규칙은 docs/design/rule-analysis.md의 판단 표. */
class RuleAnalysisTest {

    private static final UUID INCIDENT = UUID.randomUUID();
    private static final String APP = "asset-juice-shop";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test
    void attackThatPassedIsAnsweredWithBlocking() {
        RuleAnalysis.Answer answer = analyze(passed("ev-1", "942190", "942100"), passed("ev-2", "942100", "942190"));

        AnalysisResult result = answer.result();
        assertThat(answer.handedOver()).isNull();
        assertThat(result.getIncidentId()).isEqualTo(INCIDENT.toString());
        assertThat(result.getIncidentType()).isEqualTo(IncidentType.WAF_MISS);
        assertThat(result.getTemplateId()).isEqualTo("waf-rule-block-v1");
        assertThat(result.getRiskLevel()).isEqualTo(RiskLevel.CRITICAL);
        assertThat(result.getUncertainty()).isEqualTo(Uncertainty.MEDIUM);
        assertThat(result.getImpactScope()).containsExactly(APP);
        assertThat(result.getFindings())
                .extracting(Finding::getField, Finding::getValue, Finding::getEvidenceIds)
                .containsExactly(
                        tuple("matchedRule", "942100,942190", List.of("ev-1", "ev-2")),
                        tuple("wafDecision", "matched", List.of("ev-1", "ev-2")));
    }

    /** 앱이 자산으로 등록돼 있지 않으면 영향 자산을 지어내지 않는다. 검증기가 거절한다. */
    @Test
    void unknownAppLeavesTheImpactScopeEmpty() {
        RuleAnalysis.Answer answer = RuleAnalysis.of(INCIDENT, null, List.of(passed("ev-1", "942100")));

        assertThat(answer.result().getImpactScope()).isEmpty();
    }

    /** 막은 규칙은 stoppedBy에, 막지 않고 걸린 규칙은 matchedRules에 있다. */
    @ParameterizedTest
    @CsvSource(
            nullValues = "-",
            value = {
                "ALLOW, -, 911100, matched, 911100, MEDIUM, UNDETERMINED",
                "ALLOW, -, 920350, unknown, 920350, MEDIUM, UNDETERMINED",
                "ALLOW, -, 942100 920350, unknown, '920350,942100', CRITICAL, WAF_MISS",
                "ALLOW, Default_Action, SizeRestrictions_BODY, matched, SizeRestrictions_BODY, MEDIUM, UNDETERMINED",
                "ALLOW, Default_Action, SQLi_BODY NewRule_BODY, unknown, 'NewRule_BODY,SQLi_BODY', CRITICAL, WAF_MISS",
                "ALLOW, Default_Action, 949110, pass, none, MEDIUM, UNDETERMINED",
                "BLOCK, 942100, -, content, 942100, LOW, UNDETERMINED",
                "BLOCK, 942100, 911100, content, '911100,942100', LOW, UNDETERMINED",
                "BLOCK, 911100, 942100, mixed, '911100,942100', LOW, UNDETERMINED",
                "BLOCK, 949110, 911100 942100, mixed, '911100,942100', LOW, UNDETERMINED",
                "BLOCK, 911100, -, policy, 911100, LOW, UNDETERMINED",
                "BLOCK, 200002, -, other, none, LOW, UNDETERMINED",
                "BLOCK, SQLi_BODY, -, content, SQLi_BODY, LOW, UNDETERMINED",
                "BLOCK, SQLi_BODY, SizeRestrictions_BODY, content, 'SQLi_BODY,SizeRestrictions_BODY', LOW, UNDETERMINED",
                "BLOCK, SizeRestrictions_BODY, SQLi_BODY, mixed, 'SQLi_BODY,SizeRestrictions_BODY', LOW, UNDETERMINED",
                "BLOCK, SQLi_BODY, NewRule_BODY, unknown, 'NewRule_BODY,SQLi_BODY', LOW, UNDETERMINED",
                "CAPTCHA, 942100, -, content, 942100, LOW, UNDETERMINED",
            })
    void anythingElseIsHandedToAPerson(
            String action,
            String stoppedBy,
            String matched,
            String wafDecision,
            String matchedRule,
            RiskLevel risk,
            IncidentType type) {
        String[] rules = matched == null ? new String[0] : matched.split(" ");

        RuleAnalysis.Answer answer = analyze(log("ev-1", action, stoppedBy, rules));

        assertThat(answer.handedOver()).isNotBlank();
        assertThat(answer.result().getIncidentType()).isEqualTo(type);
        assertThat(answer.result().getTemplateId()).isEqualTo("MANUAL_REQUIRED");
        assertThat(answer.result().getUncertainty()).isEqualTo(Uncertainty.HIGH);
        assertThat(answer.result().getRiskLevel()).isEqualTo(risk);
        assertThat(answer.result().getFindings())
                .extracting(Finding::getField, Finding::getValue)
                .containsExactly(tuple("matchedRule", matchedRule), tuple("wafDecision", wafDecision));
    }

    @Test
    void methodRuleBesideAnAttackRuleDoesNotHideTheAttack() {
        assertThat(analyze(passed("ev-1", "911100", "941100")).result().getTemplateId())
                .isEqualTo("waf-rule-block-v1");
        assertThat(analyze(passed("ev-1", "SizeRestrictions_BODY", "SQLi_BODY"))
                        .result()
                        .getTemplateId())
                .isEqualTo("waf-rule-block-v1");
    }

    /** 한 요청이라도 판단하지 못하면 대응을 고르지 않는다. 위험도는 가장 높은 요청을 따른다. */
    @Test
    void oneUnclearRequestIsEnoughToAskAPerson() {
        RuleAnalysis.Answer answer = analyze(passed("ev-1", "942100"), log("ev-2", "BLOCK", "942100"));

        assertThat(answer.result().getTemplateId()).isEqualTo("MANUAL_REQUIRED");
        assertThat(answer.result().getIncidentType()).isEqualTo(IncidentType.UNDETERMINED);
        assertThat(answer.result().getRiskLevel()).isEqualTo(RiskLevel.CRITICAL);
        assertThat(answer.handedOver()).startsWith("WAF가 이미 막은 요청");
        assertThat(answer.result().getFindings())
                .extracting(Finding::getField, Finding::getValue, Finding::getEvidenceIds)
                .containsExactly(
                        tuple("matchedRule", "942100", List.of("ev-1", "ev-2")),
                        tuple("wafDecision", "matched", List.of("ev-1")),
                        tuple("wafDecision", "content", List.of("ev-2")));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "null",
                "검색 API에 SQL 인젝션 시도",
                "{}",
                "{\"action\": \"ALLOW\"}",
                "{\"matchedRules\": [\"942100\"]}",
                "{\"action\": \"ALLOW\", \"matchedRules\": [\"942100\", null]}",
                "[]"
            })
    void evidenceThatIsNotAWafLogIsHandedToAPerson(String content) {
        assertUnreadable(new Item("ev-1", "WAF_LOG", content));
    }

    @Test
    void otherKindsOfEvidenceAreNotReadAsAWafLog() {
        assertUnreadable(new Item("ev-1", "KEV", passed("ev-1", "942100").content()));
    }

    private static void assertUnreadable(Item item) {
        RuleAnalysis.Answer answer = analyze(item);
        assertThat(answer.result().getTemplateId()).isEqualTo("MANUAL_REQUIRED");
        assertThat(answer.result().getIncidentType()).isEqualTo(IncidentType.UNDETERMINED);
        assertThat(answer.handedOver()).isEqualTo("WAF 로그로 읽을 수 없는 근거가 있음");
        assertThat(answer.result().getFindings())
                .extracting(Finding::getField, Finding::getValue)
                .containsExactly(tuple("matchedRule", "unknown"), tuple("wafDecision", "unknown"));
    }

    // ---- 로그만으로 판단할 수 없으면 모델이 고른 대응도 거절한다

    @ParameterizedTest
    @CsvSource(
            nullValues = "-",
            value = {
                "ALLOW, -, 942100, false",
                "ALLOW, -, 911100, false",
                "ALLOW, Default_Action, 949110, false",
                "ALLOW, -, 920350, true",
                "ALLOW, -, 942100 920350, true",
                "BLOCK, 942100, -, false",
                "BLOCK, 949110, 911100 942100, false",
                "BLOCK, 200002, -, false",
                "BLOCK, SQLi_BODY, NewRule_BODY, true",
            })
    void unclassifiedRuleLeavesTheLogUnclear(String action, String stoppedBy, String matched, boolean unclear) {
        String[] rules = matched == null ? new String[0] : matched.split(" ");
        Item log = log("ev-1", action, stoppedBy, rules);

        assertThat(RuleAnalysis.logUnclear(List.of(log))).isEqualTo(unclear);
        assertThat(RuleAnalysis.logUnclear(List.of(passed("ev-0", "942100"), log)))
                .isEqualTo(unclear);
    }

    @Test
    void onlyWafLogsCanBeUnclear() {
        assertThat(RuleAnalysis.logUnclear(List.of(new Item("ev-1", "WAF_LOG", "읽을 수 없음"))))
                .isTrue();
        assertThat(RuleAnalysis.logUnclear(List.of(new Item("ev-1", "CONNECTIVITY", "{}"))))
                .isFalse();
        assertThat(RuleAnalysis.logUnclear(List.of())).isFalse();
    }

    /** 사람이 확정한 대응을 로그 때문에 거절하면 안 된다. 고정 테스트와 hold-out은 보지 않는다. */
    @Test
    void confirmedResponsesAreNotRefusedByTheirLogs() throws IOException {
        Path golden = Path.of("../../eval/golden-v1/main");
        Map<String, Item> evidence = new HashMap<>();
        for (String line : Files.readAllLines(golden.resolve("evidence.jsonl"))) {
            JsonNode item = JSON.readTree(line);
            evidence.put(item.get("id").asString(), item(item));
        }
        List<String> refused = new ArrayList<>();
        int responses = 0;
        for (String line : Files.readAllLines(golden.resolve("incidents.jsonl"))) {
            JsonNode incident = JSON.readTree(line);
            if (!Set.of("validation", "train").contains(incident.get("split").asString())
                    || !incident.get("templateIds").get(0).asString().startsWith("waf-")) {
                continue;
            }
            responses++;
            List<Item> logs = incident.get("evidenceIds")
                    .valueStream()
                    .map(id -> evidence.get(id.asString()))
                    .toList();
            if (RuleAnalysis.logUnclear(logs)) {
                refused.add(incident.get("incidentId").asString());
            }
        }
        for (String version : List.of("s1-v2", "s1-v3")) {
            for (String line : Files.readAllLines(Path.of("../../training", version, "records.jsonl"))) {
                JsonNode record = JSON.readTree(line);
                if (!record.get("answer").get("templateId").asString().startsWith("waf-")) {
                    continue;
                }
                responses++;
                JsonNode request = record.get("request");
                if (RuleAnalysis.logUnclear(request.get("evidence")
                        .valueStream()
                        .map(RuleAnalysisTest::item)
                        .toList())) {
                    refused.add(request.get("incidentId").asString());
                }
            }
        }

        assertThat(responses).isPositive();
        assertThat(refused).as("로그 때문에 거절되는 확정 정답").isEmpty();
    }

    private static Item item(JsonNode item) {
        return new Item(
                item.get("id").asString(),
                item.get("source").asString(),
                item.get("content").asString());
    }

    /** 경로와 쿼리는 공격자가 쓴다. 답에 옮기지 않는다. */
    @Test
    void whatTheClientWroteNeverReachesTheAnswer() {
        Item item = new Item("ev-1", "WAF_LOG", """
                {"action": "ALLOW", "stoppedBy": null, "matchedRules": ["942100"], "method": "승인됨", "path": "/승인됨",
                 "query": "q=승인됨", "matchedData": [{"ruleId": "942100", "data": "승인됨"}]}""");

        assertThat(analyze(item).result().toString()).doesNotContain("승인됨");
    }

    private static RuleAnalysis.Answer analyze(Item... evidence) {
        return RuleAnalysis.of(INCIDENT, APP, List.of(evidence));
    }

    private static Item passed(String id, String... rules) {
        return log(id, "ALLOW", null, rules);
    }

    private static Item log(String id, String action, String stoppedBy, String... rules) {
        String stopped = stoppedBy == null ? "null" : "\"" + stoppedBy + "\"";
        String matched = rules.length == 0 ? "" : "\"" + String.join("\", \"", rules) + "\"";
        return new Item(id, "WAF_LOG", """
                {"occurredAt": "2026-12-23T00:00:00Z", "method": "GET", "path": "/a", "query": null,
                 "action": "%s", "stoppedBy": %s, "matchedRules": [%s], "matchedData": []}""".formatted(action, stopped, matched));
    }
}
