package io.github.gumwoo.defenseloop.analysis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.IncidentType;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.RiskLevel;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.Uncertainty;
import io.github.gumwoo.defenseloop.contract.Finding;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence.Item;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** 연결 시험으로 만든 사건의 분석. 규칙은 docs/design/rule-analysis.md. */
class NetworkRuleAnalysisTest {

    private static final UUID INCIDENT = UUID.randomUUID();
    private static final String SHOP = "asset-shop";

    @Test
    void openConnectionIsNamedAndHandedToAPerson() {
        RuleAnalysis.Answer answer =
                analyze(checked("ev-1", "orders", true, "OPEN"), checked("ev-2", "web", false, "OPEN"));

        AnalysisResult result = answer.result();
        assertThat(answer.handedOver()).startsWith("허용되지 않은 내부 통신이 열려 있음");
        assertThat(result.getIncidentId()).isEqualTo(INCIDENT.toString());
        assertThat(result.getIncidentType()).isEqualTo(IncidentType.NETWORK_POLICY_VIOLATION);
        assertThat(result.getTemplateId()).isEqualTo("MANUAL_REQUIRED");
        assertThat(result.getRiskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(result.getUncertainty()).isEqualTo(Uncertainty.LOW);
        assertThat(result.getImpactScope()).containsExactly(SHOP);
        assertThat(result.getFindings())
                .extracting(Finding::getField, Finding::getValue, Finding::getEvidenceIds)
                .containsExactly(tuple("disallowedConnection", "web -> ledger:5432", List.of("ev-2")));
    }

    @Test
    void eachOpenConnectionCitesItsOwnEvidence() {
        RuleAnalysis.Answer answer = analyze(checked("ev-1", "a", false, "OPEN"), checked("ev-2", "b", false, "OPEN"));

        assertThat(answer.result().getFindings())
                .extracting(Finding::getValue, Finding::getEvidenceIds)
                .containsExactly(
                        tuple("a -> ledger:5432", List.of("ev-1")), tuple("b -> ledger:5432", List.of("ev-2")));
    }

    @Test
    void unregisteredNamespaceLeavesTheImpactScopeEmpty() {
        assertThat(RuleAnalysis.of(INCIDENT, null, List.of(checked("ev-1", "web", false, "OPEN")))
                        .result()
                        .getImpactScope())
                .isEmpty();
    }

    @Test
    void nothingOpenMeansNoViolation() {
        RuleAnalysis.Answer answer = analyze(
                checked("ev-1", "orders", true, "OPEN"),
                checked("ev-2", "web", false, "BLOCKED"),
                checked("ev-3", "other", false, "UNKNOWN"));

        assertUndetermined(answer, "none", "ev-1", "ev-2", "ev-3");
    }

    /** 읽지 못한 근거가 하나라도 있으면 나머지로 판단하지 않는다. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "null",
                "[]",
                "{}",
                "{\"source\": \"web\", \"destination\": \"ledger\", \"port\": 5432, \"allowed\": false}",
                "{\"source\": \"web\", \"destination\": \"ledger\", \"port\": 5432, \"result\": \"OPEN\"}",
            })
    void unreadableEvidenceIsNotJudged(String content) {
        assertUndetermined(
                analyze(checked("ev-1", "web", false, "OPEN"), new Item("ev-2", "CONNECTIVITY", content)),
                "unknown",
                "ev-2");
    }

    /** 한 사건에 섞일 일은 없지만, 섞이면 WAF 로그로 읽지 못해 사람이 본다. */
    @Test
    void mixedWithWafLogsIsNotJudged() {
        RuleAnalysis.Answer answer = analyze(checked("ev-1", "web", false, "OPEN"), new Item("ev-2", "WAF_LOG", "{}"));

        assertThat(answer.handedOver()).isNotBlank();
        assertThat(answer.result().getIncidentType()).isEqualTo(IncidentType.UNDETERMINED);
        assertThat(answer.result().getTemplateId()).isEqualTo("MANUAL_REQUIRED");
    }

    private static void assertUndetermined(RuleAnalysis.Answer answer, String value, String... evidence) {
        assertThat(answer.handedOver()).isNotBlank();
        assertThat(answer.result().getIncidentType()).isEqualTo(IncidentType.UNDETERMINED);
        assertThat(answer.result().getTemplateId()).isEqualTo("MANUAL_REQUIRED");
        assertThat(answer.result().getUncertainty()).isEqualTo(Uncertainty.HIGH);
        assertThat(answer.result().getFindings())
                .extracting(Finding::getField, Finding::getValue, Finding::getEvidenceIds)
                .containsExactly(tuple("disallowedConnection", value, List.of(evidence)));
    }

    private static RuleAnalysis.Answer analyze(Item... evidence) {
        return RuleAnalysis.of(INCIDENT, SHOP, List.of(evidence));
    }

    private static Item checked(String id, String source, boolean allowed, String result) {
        return new Item(id, "CONNECTIVITY", """
                {"testedAt": "2026-12-25T00:00:00Z", "source": "%s", "destination": "ledger", "port": 5432,
                 "allowed": %s, "result": "%s"}""".formatted(source, allowed, result));
    }
}
