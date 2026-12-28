package io.github.gumwoo.defenseloop.analysis;

import static io.github.gumwoo.defenseloop.analysis.RuleAnalysis.MANUAL_REQUIRED;
import static io.github.gumwoo.defenseloop.analysis.RuleAnalysis.UNKNOWN;
import static io.github.gumwoo.defenseloop.analysis.RuleAnalysis.finding;

import io.github.gumwoo.defenseloop.analysis.RuleAnalysis.Answer;
import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.IncidentType;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.RiskLevel;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.Uncertainty;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import java.util.List;
import java.util.UUID;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/** 대량 조회로 만든 사건의 분석. 기준을 넘었는지는 탐지가 이미 정했다. 자동으로 적용할 대응이 없어 늘 사람에게 넘긴다. */
final class LookupRuleAnalysis {

    /** 근거(LOOKUP)의 내용에서 쓰는 값. 쓰는 쪽은 detection의 LookupIncidents다. */
    private record LookupLog(String method, String path) {}

    static final String SOURCE = "LOOKUP";

    private static final String FIELD = "enumeratedLookup";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private LookupRuleAnalysis() {}

    /**
     * 뜻은 {@link RuleAnalysis#of}와 같다.
     *
     * @param evidence 탐지는 사건마다 하나만 붙인다
     */
    static Answer of(UUID incidentId, String attackedAssetId, List<IncidentEvidence.Item> evidence) {
        List<String> ids = evidence.stream().map(IncidentEvidence.Item::id).toList();
        LookupLog log = parse(evidence.getFirst());

        AnalysisResult result = new AnalysisResult();
        result.setIncidentId(incidentId.toString());
        result.setTemplateId(MANUAL_REQUIRED);
        result.setImpactScope(attackedAssetId == null ? List.of() : List.of(attackedAssetId));
        if (log == null) {
            result.setFindings(List.of(finding(FIELD, UNKNOWN, ids)));
            result.setIncidentType(IncidentType.UNDETERMINED);
            result.setRiskLevel(RiskLevel.MEDIUM);
            result.setUncertainty(Uncertainty.HIGH);
            return new Answer(result, "대량 조회 기록으로 읽을 수 없는 근거가 있음");
        }
        result.setFindings(List.of(finding(FIELD, log.method() + " " + log.path(), ids)));
        result.setIncidentType(IncidentType.LOOKUP_ENUMERATION);
        result.setRiskLevel(RiskLevel.HIGH);
        // 조회에 성공했는지, 권한이 있는 조회였는지는 WAF 로그에 없다.
        result.setUncertainty(Uncertainty.HIGH);
        return new Answer(result, "대량 조회에는 자동으로 적용할 대응이 없음. 기준을 넘은 IP와 앱의 조회 권한을 직접 확인해야 함");
    }

    /** @return 형식이 다르면 null */
    private static LookupLog parse(IncidentEvidence.Item item) {
        try {
            LookupLog log = JSON.readValue(item.content(), LookupLog.class);
            return log != null && log.method() != null && log.path() != null ? log : null;
        } catch (JacksonException e) {
            return null;
        }
    }
}
