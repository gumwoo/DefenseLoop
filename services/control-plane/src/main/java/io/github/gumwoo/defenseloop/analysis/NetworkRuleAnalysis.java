package io.github.gumwoo.defenseloop.analysis;

import static io.github.gumwoo.defenseloop.analysis.RuleAnalysis.MANUAL_REQUIRED;
import static io.github.gumwoo.defenseloop.analysis.RuleAnalysis.UNKNOWN;
import static io.github.gumwoo.defenseloop.analysis.RuleAnalysis.finding;

import io.github.gumwoo.defenseloop.analysis.RuleAnalysis.Answer;
import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.IncidentType;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.RiskLevel;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.Uncertainty;
import io.github.gumwoo.defenseloop.contract.Finding;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/** 연결 시험으로 만든 사건의 분석. 위반인지는 탐지가 이미 정했고, 여기서는 근거를 읽어 계약의 형식으로 옮긴다. 정책을 어떻게 고칠지는 실행기가 정한다. */
final class NetworkRuleAnalysis {

    /** 근거(CONNECTIVITY)의 내용에서 쓰는 값. 쓰는 쪽은 detection의 NetworkIncidents다. */
    private record ConnectionLog(String source, String destination, Integer port, Boolean allowed, String result) {

        boolean complete() {
            return source != null && destination != null && port != null && allowed != null && result != null;
        }
    }

    static final String SOURCE = "CONNECTIVITY";

    private static final String RESTORE_POLICY = "network-policy-restore-v1";
    private static final String FIELD = "disallowedConnection";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private NetworkRuleAnalysis() {}

    /** 뜻은 {@link RuleAnalysis#of}와 같다. */
    static Answer of(UUID incidentId, String attackedAssetId, List<IncidentEvidence.Item> evidence) {
        List<Finding> violations = new ArrayList<>();
        List<String> unreadable = new ArrayList<>();
        for (IncidentEvidence.Item item : evidence) {
            ConnectionLog log = parse(item);
            if (log == null) {
                unreadable.add(item.id());
            } else if (!log.allowed() && log.result().equals("OPEN")) {
                String connection = "%s -> %s:%d".formatted(log.source(), log.destination(), log.port());
                violations.add(finding(FIELD, connection, List.of(item.id())));
            }
        }
        if (!unreadable.isEmpty()) {
            return undetermined(
                    incidentId, attackedAssetId, finding(FIELD, UNKNOWN, unreadable), "연결 시험의 결과로 읽을 수 없는 근거가 있음");
        }
        if (violations.isEmpty()) {
            List<String> all = evidence.stream().map(IncidentEvidence.Item::id).toList();
            return undetermined(
                    incidentId, attackedAssetId, finding(FIELD, "none", all), "근거로 붙은 연결 시험에 허용되지 않은 통신이 없음");
        }
        AnalysisResult result = result(incidentId, attackedAssetId, violations);
        result.setTemplateId(RESTORE_POLICY);
        result.setIncidentType(IncidentType.NETWORK_POLICY_VIOLATION);
        result.setRiskLevel(RiskLevel.HIGH);
        result.setUncertainty(Uncertainty.LOW);
        return new Answer(result, null);
    }

    private static Answer undetermined(UUID incidentId, String attackedAssetId, Finding finding, String why) {
        AnalysisResult result = result(incidentId, attackedAssetId, List.of(finding));
        result.setIncidentType(IncidentType.UNDETERMINED);
        result.setRiskLevel(RiskLevel.MEDIUM);
        result.setUncertainty(Uncertainty.HIGH);
        return new Answer(result, why);
    }

    private static AnalysisResult result(UUID incidentId, String attackedAssetId, List<Finding> findings) {
        AnalysisResult result = new AnalysisResult();
        result.setIncidentId(incidentId.toString());
        result.setFindings(findings);
        result.setTemplateId(MANUAL_REQUIRED);
        result.setImpactScope(attackedAssetId == null ? List.of() : List.of(attackedAssetId));
        return result;
    }

    /** @return 형식이 다르면 null */
    private static ConnectionLog parse(IncidentEvidence.Item item) {
        try {
            ConnectionLog log = JSON.readValue(item.content(), ConnectionLog.class);
            return log != null && log.complete() ? log : null;
        } catch (JacksonException e) {
            return null;
        }
    }
}
