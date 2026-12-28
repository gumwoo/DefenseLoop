package io.github.gumwoo.defenseloop.analysis;

import static io.github.gumwoo.defenseloop.incident.IncidentState.*;

import io.github.gumwoo.defenseloop.evidence.IncidentEvidence;
import io.github.gumwoo.defenseloop.incident.IncidentState;
import io.github.gumwoo.defenseloop.incident.IncidentTransitions;
import io.github.gumwoo.defenseloop.incident.PlanProposed;
import io.github.gumwoo.defenseloop.incident.ResponsePlans;
import io.github.gumwoo.defenseloop.incident.ResponsePlans.LockedIncident;
import io.github.gumwoo.defenseloop.validation.PlanValidator;
import io.github.gumwoo.defenseloop.validation.ValidationContext;
import io.github.gumwoo.defenseloop.validation.ValidationContext.TargetAsset;
import io.github.gumwoo.defenseloop.validation.ValidationResult;
import io.github.gumwoo.defenseloop.validation.Violation;
import io.github.gumwoo.defenseloop.validation.Violation.Code;
import java.nio.charset.StandardCharsets;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

/**
 * 분석 결과를 받아 저장하고, 검증하고, 사건을 옮긴다. 규칙은 docs/design/approval-flow.md를 따른다. 모델이 쓴 결과와 규칙으로 만든 결과를 똑같이 검증한다.
 *
 * <p>세 가지를 사건 행을 잠근 한 트랜잭션에서 한다. 따로 하면 검증하는 사이 다시 분석된 사건이, 검증하지 않은 분석 결과로 PROPOSED가 될 수 있다.
 *
 * <p>통과한 대응안이 WAF에서 무엇을 바꿀지는 여기서 정하지 않는다. WAF를 읽어야 하는데 이 모듈은 execution에 닿을 수 없고, 사건을 잠근 채 외부를 부르지도 않는다. 같은
 * 트랜잭션에서 발행한 {@link PlanProposed}를 response 모듈이 이어받는다.
 */
@Service
public class AnalysisIntake {

    public enum Outcome {
        /** 검증 규칙을 통과했다. 바꿀 내용이 정해지면 사람의 승인을 기다린다. */
        PROPOSED,
        /** 대응안이 없거나 검증에서 거절됐다. 이유는 감사 로그에 있다. */
        MANUAL_REQUIRED,
        /** 사건이 분석을 기다리는 상태(TRIAGED)가 아니다. 아무것도 저장하지 않았다. */
        STALE,
        NOT_FOUND
    }

    static final String RULE_ANALYSIS = "system:rule-analysis";
    static final String MODEL_ANALYSIS = "system:analysis";
    static final String NO_EVIDENCE = "붙은 근거가 없어 분석하지 않음";
    private static final String VALIDATOR = "system:validator";

    // 대응안이라고 볼 수 없는 결과. PROPOSED를 거치지 않는다(상태 머신의 TRIAGED -> MANUAL_REQUIRED).
    private static final Set<Code> NO_PROPOSAL = EnumSet.of(
            Code.SCHEMA_INVALID, Code.MANUAL_REQUIRED_SELECTED, Code.NO_ACTION_SELECTED, Code.TARGET_MISSING);

    private static final int MAX_VIOLATIONS_IN_REASON = 10;

    /**
     * 분석 결과를 쓴 쪽.
     *
     * @param analyzer {@code analysis_result.analyzer}
     * @param handedOver 대응을 고르지 않은 이유. 모델이 쓴 결과에는 없다(null)
     * @param instead 모델 대신 규칙으로 분석한 이유. 없으면 null
     */
    private record Author(String analyzer, String actor, String handedOver, String instead) {

        String explain(String reason) {
            return instead == null ? reason : reason + ". " + instead;
        }
    }

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final JdbcClient jdbc;
    private final ResponsePlans plans;
    private final IncidentTransitions transitions;
    private final IncidentEvidence evidence;
    private final PlanValidator validator;
    private final ApplicationEventPublisher events;

    AnalysisIntake(
            JdbcClient jdbc,
            ResponsePlans plans,
            IncidentTransitions transitions,
            IncidentEvidence evidence,
            PlanValidator validator,
            ApplicationEventPublisher events) {
        this.jdbc = jdbc;
        this.plans = plans;
        this.transitions = transitions;
        this.evidence = evidence;
        this.validator = validator;
        this.events = events;
    }

    /**
     * 모델이 쓴 분석 결과 하나를 받는다. 호출한 쪽에 트랜잭션이 있으면 거기에 참여한다.
     *
     * @param raw 모델이 쓴 원문. 계약에 맞지 않아도 된다.
     */
    @Transactional
    public Outcome receive(UUID incidentId, String raw) {
        return receive(incidentId, raw, new Author("MODEL", MODEL_ANALYSIS, null, null));
    }

    /**
     * 규칙으로 만든 분석 결과를 받는다.
     *
     * @param instead 모델 대신 규칙으로 분석한 이유. 처음부터 규칙으로 분석하면 null
     */
    @Transactional
    Outcome receive(UUID incidentId, RuleAnalysis.Answer answer, String instead) {
        return receive(
                incidentId,
                JSON.writeValueAsString(answer.result()),
                new Author("RULES", RULE_ANALYSIS, answer.handedOver(), instead));
    }

    private Outcome receive(UUID incidentId, String raw, Author author) {
        Optional<LockedIncident> incident = plans.lock(incidentId);
        if (incident.isEmpty()) {
            return Outcome.NOT_FOUND;
        }
        if (incident.get().state() != TRIAGED) {
            return Outcome.STALE;
        }
        String targetAssetId = incident.get().targetAssetId();
        String text = storable(raw);
        ValidationResult result = validator.validate(text, context(incidentId, targetAssetId));
        UUID analysisResultId = store(incidentId, text, targetAssetId, author.analyzer());
        plans.replace(incidentId, analysisResultId);

        List<Violation> violations =
                result instanceof ValidationResult.Rejected rejected ? rejected.violations() : List.of();
        if (violations.stream().map(Violation::code).anyMatch(NO_PROPOSAL::contains)) {
            // 넘긴 이유가 있으면 그것을 남긴다. 넘긴 것 말고 다른 위반이 있으면 넘긴 이유만으로는 설명이 안 된다.
            boolean explained = author.handedOver() != null
                    && violations.stream().allMatch(it -> it.code() == Code.MANUAL_REQUIRED_SELECTED);
            String reason = explained ? author.handedOver() : "no proposal: " + describe(violations);
            move(incidentId, TRIAGED, MANUAL_REQUIRED, author.actor(), author.explain(reason));
            return Outcome.MANUAL_REQUIRED;
        }
        move(incidentId, TRIAGED, PROPOSED, author.actor(), author.explain("analysis result " + analysisResultId));
        if (!violations.isEmpty()) {
            move(incidentId, PROPOSED, MANUAL_REQUIRED, VALIDATOR, "rejected: " + describe(violations));
            return Outcome.MANUAL_REQUIRED;
        }
        events.publishEvent(new PlanProposed(incidentId, analysisResultId));
        return Outcome.PROPOSED;
    }

    private ValidationContext context(UUID incidentId, String targetAssetId) {
        Map<String, String> kindByAsset = jdbc
                .sql("SELECT id, kind FROM asset")
                .query((rs, row) -> Map.entry(rs.getString("id"), rs.getString("kind")))
                .list()
                .stream()
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
        TargetAsset target =
                targetAssetId == null ? null : new TargetAsset(targetAssetId, kindByAsset.get(targetAssetId));
        List<IncidentEvidence.Item> collected = evidence.collectedFor(incidentId);
        return new ValidationContext(
                incidentId.toString(),
                evidence.idsOf(incidentId),
                collected.stream().map(IncidentEvidence.Item::source).collect(Collectors.toSet()),
                kindByAsset.keySet(),
                target,
                RuleAnalysis.logUnclear(collected));
    }

    private UUID store(UUID incidentId, String text, String targetAssetId, String analyzer) {
        return jdbc.sql("""
                        INSERT INTO analysis_result (incident_id, raw, target_asset_id, analyzer)
                        VALUES (:incidentId, :raw, :targetAssetId, :analyzer)
                        RETURNING id
                        """)
                .param("incidentId", incidentId)
                .param("raw", text)
                .param("targetAssetId", targetAssetId)
                .param("analyzer", analyzer)
                .query(UUID.class)
                .single();
    }

    private void move(UUID incidentId, IncidentState from, IncidentState to, String actor, String reason) {
        IncidentTransitions.Result result = transitions.transition(incidentId, from, to, actor, reason);
        if (result != IncidentTransitions.Result.APPLIED) {
            throw new IllegalStateException("locked incident was not moved: " + result);
        }
    }

    /**
     * PostgreSQL TEXT에 넣을 수 있는 글자로 바꾼다. NUL과 짝이 없는 surrogate는 넣지 못한다. 검증하기 전에 바꿔서, 검증한 글자와 저장한 글자가 늘
     * 같게 한다.
     */
    private static String storable(String raw) {
        return new String(raw.getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8).replace('\0', '\uFFFD');
    }

    /** 규칙 코드와 위치만 쓴다. 모델이 쓴 문자열은 들어가지 않는다. 대응안이 아닌 이유가 개수에 묻히지 않게 앞에 쓴다. */
    private static String describe(List<Violation> violations) {
        String shown = violations.stream()
                .sorted(Comparator.comparing(violation -> !NO_PROPOSAL.contains(violation.code())))
                .limit(MAX_VIOLATIONS_IN_REASON)
                .map(violation -> (violation.code() + " " + violation.path()).strip())
                .collect(Collectors.joining(", "));
        int hidden = violations.size() - MAX_VIOLATIONS_IN_REASON;
        return hidden > 0 ? shown + " (+" + hidden + " more)" : shown;
    }
}
