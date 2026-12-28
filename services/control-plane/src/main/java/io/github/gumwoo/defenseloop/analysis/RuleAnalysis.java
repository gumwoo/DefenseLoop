package io.github.gumwoo.defenseloop.analysis;

import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.IncidentType;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.RiskLevel;
import io.github.gumwoo.defenseloop.contract.AnalysisResult.Uncertainty;
import io.github.gumwoo.defenseloop.contract.Finding;
import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.evidence.WafRuleKind;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * AI 없이 정해 둔 규칙만으로 하는 분석. 규칙은 docs/design/rule-analysis.md를 따른다.
 *
 * <p>사건에 붙은 근거만 보고, 모델과 같은 계약으로 답한다. 요청을 보낸 쪽이 쓴 값(경로, 쿼리, 규칙에 걸린 값)은 읽지 않는다.
 */
final class RuleAnalysis {

    /** @param handedOver 대응을 고르지 않고 사람에게 넘긴 이유. 대응을 골랐으면 null */
    record Answer(AnalysisResult result, String handedOver) {}

    /** 근거(WAF_LOG)의 내용에서 쓰는 값. 쓰는 쪽은 detection의 WafIncidents다. */
    private record RequestLog(String action, String stoppedBy, List<String> matchedRules) {}

    /** 요청 하나를 읽은 결과. 사건에 여럿 섞여 있으면 먼저 적은 것이 사건의 판단을 정한다. */
    private enum Reading {
        UNREADABLE(IncidentType.UNDETERMINED, RiskLevel.MEDIUM, "WAF 로그로 읽을 수 없는 근거가 있음"),
        BLOCKED(IncidentType.UNDETERMINED, RiskLevel.LOW, "WAF가 이미 막은 요청임. 공격을 막은 것인지 정상 요청을 막은 것인지 로그로 가릴 수 없음"),
        /** 분류하지 않은 규칙은 보내는 쪽이 일부러 걸리게 할 수 있다(Host를 IP로 쓰면 920350). 그래도 위험도는 낮추지 않는다. */
        ATTACK_WITH_UNCLASSIFIED(IncidentType.WAF_MISS, RiskLevel.CRITICAL, "공격을 찾는 규칙과 함께, 무엇을 찾는지 분류하지 않은 규칙에 걸림"),
        UNCLASSIFIED(IncidentType.UNDETERMINED, RiskLevel.MEDIUM, "무엇을 찾는지 분류하지 않은 규칙에 걸림"),
        NO_ATTACK_RULE(IncidentType.UNDETERMINED, RiskLevel.MEDIUM, "공격을 찾는 규칙에 걸리지 않아 공격인지 가릴 수 없음"),
        ATTACK_PASSED(IncidentType.WAF_MISS, RiskLevel.CRITICAL, null);

        private final IncidentType type;
        private final RiskLevel risk;
        private final String handedOver;

        Reading(IncidentType type, RiskLevel risk, String handedOver) {
            this.type = type;
            this.risk = risk;
            this.handedOver = handedOver;
        }
    }

    /** @param matchedRule 계약의 같은 이름 판단 값 */
    private record ReadRequest(String evidenceId, Reading reading, String matchedRule, String wafDecision) {}

    private static final String BLOCK_RULES = "waf-rule-block-v1";
    static final String MANUAL_REQUIRED = "MANUAL_REQUIRED";
    static final String UNKNOWN = "unknown";
    private static final String WAF_LOG = "WAF_LOG";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private RuleAnalysis() {}

    /**
     * @param attackedAssetId 탐지된 자산. 정해지지 않았으면 null
     * @param evidence 사건에 붙은 근거. 하나 이상이다
     */
    static Answer of(UUID incidentId, String attackedAssetId, List<IncidentEvidence.Item> evidence) {
        if (evidence.stream().allMatch(item -> item.source().equals(NetworkRuleAnalysis.SOURCE))) {
            return NetworkRuleAnalysis.of(incidentId, attackedAssetId, evidence);
        }
        if (evidence.stream().allMatch(item -> item.source().equals(LookupRuleAnalysis.SOURCE))) {
            return LookupRuleAnalysis.of(incidentId, attackedAssetId, evidence);
        }
        List<ReadRequest> requests = evidence.stream().map(RuleAnalysis::read).toList();
        Reading decisive = requests.stream()
                .map(ReadRequest::reading)
                .min(Comparator.naturalOrder())
                .orElseThrow();
        boolean attackPassed = decisive == Reading.ATTACK_PASSED;

        AnalysisResult result = new AnalysisResult();
        result.setIncidentId(incidentId.toString());
        result.setIncidentType(decisive.type);
        result.setRiskLevel(requests.stream()
                .map(request -> request.reading().risk)
                .max(Comparator.naturalOrder())
                .orElseThrow());
        result.setFindings(findings(requests));
        result.setTemplateId(attackPassed ? BLOCK_RULES : MANUAL_REQUIRED);
        result.setImpactScope(attackedAssetId == null ? List.of() : List.of(attackedAssetId));
        result.setUncertainty(attackPassed ? Uncertainty.MEDIUM : Uncertainty.HIGH);
        return new Answer(result, decisive.handedOver);
    }

    /**
     * WAF 로그만으로 판단할 수 없는 요청이 섞여 있는지. 분류하지 않은 규칙에 걸렸거나 로그를 읽을 수 없으면 그렇다.
     *
     * <p>막힌 요청에 분류하지 않은 규칙이 걸리면 {@link Reading}은 BLOCKED이므로 wafDecision으로 본다. WAF 로그가 아닌 근거는 보지 않는다.
     */
    static boolean logUnclear(List<IncidentEvidence.Item> evidence) {
        return evidence.stream()
                .filter(item -> item.source().equals(WAF_LOG))
                .anyMatch(item -> read(item).wafDecision().equals(UNKNOWN));
    }

    private static ReadRequest read(IncidentEvidence.Item item) {
        RequestLog log = parse(item);
        if (log == null) {
            return new ReadRequest(item.id(), Reading.UNREADABLE, UNKNOWN, UNKNOWN);
        }
        List<String> rules = Stream.concat(Stream.ofNullable(log.stoppedBy()), log.matchedRules().stream())
                .filter(ruleId -> WafRuleKind.of(ruleId) != WafRuleKind.NOT_DETECTION)
                .distinct()
                .sorted()
                .toList();
        Set<WafRuleKind> kinds = rules.stream()
                .map(WafRuleKind::of)
                .collect(Collectors.toCollection(() -> EnumSet.noneOf(WafRuleKind.class)));
        boolean blocked = !log.action().equals("ALLOW");
        return new ReadRequest(
                item.id(),
                reading(blocked, kinds),
                rules.isEmpty() ? "none" : String.join(",", rules),
                wafDecision(blocked, log.stoppedBy(), kinds));
    }

    /** @return WAF 로그가 아니거나 형식이 다르면 null */
    private static RequestLog parse(IncidentEvidence.Item item) {
        if (!item.source().equals(WAF_LOG)) {
            return null;
        }
        try {
            RequestLog log = JSON.readValue(item.content(), RequestLog.class);
            boolean complete = log != null
                    && log.action() != null
                    && log.matchedRules() != null
                    && !log.matchedRules().contains(null);
            return complete ? log : null;
        } catch (JacksonException e) {
            return null;
        }
    }

    private static Reading reading(boolean blocked, Set<WafRuleKind> kinds) {
        if (blocked) {
            return Reading.BLOCKED;
        }
        boolean attack = kinds.contains(WafRuleKind.CONTENT);
        if (kinds.contains(WafRuleKind.UNCLASSIFIED)) {
            return attack ? Reading.ATTACK_WITH_UNCLASSIFIED : Reading.UNCLASSIFIED;
        }
        return attack ? Reading.ATTACK_PASSED : Reading.NO_ATTACK_RULE;
    }

    /** 값의 뜻은 eval/label-guide.md 2-2절의 판정표와 같다. */
    private static String wafDecision(boolean blocked, String stoppedBy, Set<WafRuleKind> kinds) {
        if (kinds.contains(WafRuleKind.UNCLASSIFIED)) {
            return UNKNOWN;
        }
        if (!blocked) {
            return kinds.isEmpty() ? "pass" : "matched";
        }
        if (kinds.size() == 2 && !WafRuleKind.stoppedByContentRule(stoppedBy)) {
            return "mixed";
        }
        return kinds.contains(WafRuleKind.CONTENT)
                ? "content"
                : kinds.contains(WafRuleKind.POLICY) ? "policy" : "other";
    }

    private static List<Finding> findings(List<ReadRequest> requests) {
        Map<String, List<String>> byRules = new LinkedHashMap<>();
        Map<String, List<String>> byDecision = new LinkedHashMap<>();
        for (ReadRequest request : requests) {
            byRules.computeIfAbsent(request.matchedRule(), value -> new ArrayList<>())
                    .add(request.evidenceId());
            byDecision
                    .computeIfAbsent(request.wafDecision(), value -> new ArrayList<>())
                    .add(request.evidenceId());
        }
        List<Finding> findings = new ArrayList<>();
        byRules.forEach((value, evidenceIds) -> findings.add(finding("matchedRule", value, evidenceIds)));
        byDecision.forEach((value, evidenceIds) -> findings.add(finding("wafDecision", value, evidenceIds)));
        return findings;
    }

    static Finding finding(String field, String value, List<String> evidenceIds) {
        Finding finding = new Finding();
        finding.setField(field);
        finding.setValue(value);
        finding.setEvidenceIds(evidenceIds);
        return finding;
    }
}
