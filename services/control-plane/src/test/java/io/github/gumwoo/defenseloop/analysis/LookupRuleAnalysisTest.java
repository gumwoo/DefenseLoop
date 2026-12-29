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

/** 대량 조회로 만든 사건의 분석. 규칙은 docs/design/rule-analysis.md. */
class LookupRuleAnalysisTest {

    private static final UUID INCIDENT = UUID.randomUUID();
    private static final String SHOP = "asset-shop";

    @Test
    void isAlwaysHandedToAPerson() {
        RuleAnalysis.Answer answer = analyze(SHOP, "{\"method\": \"GET\", \"path\": \"/lookup\", \"values\": 11}");

        AnalysisResult result = answer.result();
        assertThat(result.getIncidentId()).isEqualTo(INCIDENT.toString());
        assertThat(result.getIncidentType()).isEqualTo(IncidentType.LOOKUP_ENUMERATION);
        assertThat(result.getRiskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(result.getUncertainty()).isEqualTo(Uncertainty.HIGH);
        assertThat(result.getTemplateId()).isEqualTo("MANUAL_REQUIRED");
        assertThat(result.getImpactScope()).containsExactly(SHOP);
        assertThat(result.getFindings())
                .extracting(Finding::getField, Finding::getValue, Finding::getEvidenceIds)
                .containsExactly(tuple("enumeratedLookup", "GET /lookup", List.of("ev-lookup-1")));
        assertThat(answer.handedOver()).contains("자동으로 적용할 대응이 없음");
        assertThat(analyze(null, "{}").result().getImpactScope()).isEmpty();
    }

    /** 할 일이 다르다. 조회 권한이 아니라 서명 키와 토큰을 확인해야 한다. */
    @Test
    void accountsAreCheckedDifferently() {
        RuleAnalysis.Answer answer =
                analyze(SHOP, "{\"method\": \"GET\", \"path\": \"/addresses\", \"account\": true}");

        assertThat(answer.result().getIncidentType()).isEqualTo(IncidentType.LOOKUP_ENUMERATION);
        assertThat(answer.handedOver()).contains("여러 계정 번호 사용", "서명 키가 유출됐는지");
        assertThat(analyze(SHOP, "{\"method\": \"GET\", \"path\": \"/lookup\", \"account\": false}")
                        .handedOver())
                .doesNotContain("계정 번호");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "null", "[]", "{}", "{\"method\": \"GET\"}", "{\"path\": \"/lookup\"}"})
    void unreadableEvidenceIsNotGuessed(String content) {
        RuleAnalysis.Answer answer = analyze(SHOP, content);

        assertThat(answer.result().getIncidentType()).isEqualTo(IncidentType.UNDETERMINED);
        assertThat(answer.result().getTemplateId()).isEqualTo("MANUAL_REQUIRED");
        assertThat(answer.result().getFindings()).extracting(Finding::getValue).containsExactly("unknown");
        assertThat(answer.handedOver()).contains("읽을 수 없는 근거");
    }

    private static RuleAnalysis.Answer analyze(String assetId, String content) {
        return RuleAnalysis.of(INCIDENT, assetId, List.of(new Item("ev-lookup-1", "LOOKUP", content)));
    }
}
