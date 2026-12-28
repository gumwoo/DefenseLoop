package io.github.gumwoo.defenseloop.incident;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.github.gumwoo.defenseloop.contract.AnalysisResult;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * 콘솔이 읽는 사건 응답. 콘솔의 TypeScript 타입은 이 형식에서 만든 OpenAPI로 생성한다(docs/design/console.md).
 *
 * <p>{@code @NotNull}이 붙은 값은 늘 있다. 나머지는 없으면 응답에서 뺀다. 그래서 콘솔 타입에서는 선택 필드가 된다.
 */
final class IncidentViews {

    private IncidentViews() {}

    /** @param truncated 사건이 더 있어 최근 것만 담았다 */
    record IncidentList(
            @NotNull List<IncidentSummary> incidents,
            @NotNull boolean truncated) {}

    /** @param riskLevel 지금 대응안의 위험도. 대응안이 없거나 계약 스키마에 맞지 않으면 없다 */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record IncidentSummary(
            @NotNull UUID id,
            @NotNull String title,
            @NotNull IncidentState state,
            @NotNull Instant stateChangedAt,
            AssetRef target,
            AnalysisResult.RiskLevel riskLevel) {}

    record AssetRef(
            @NotNull String id,
            @NotNull String name,
            @NotNull String kind) {}

    /**
     * @param source 탐지된 자산
     * @param target 대응을 적용할 자산
     * @param plan 지금 대응안(가장 최근에 받은 분석 결과)
     * @param lookupClients 대량 조회로 만든 사건에만 있다
     * @param history 이 사건과 그 대응안들에 대한 감사 기록. 기록한 순서다
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record IncidentDetail(
            @NotNull UUID id,
            @NotNull String title,
            @NotNull IncidentState state,
            @NotNull Instant stateChangedAt,
            @NotNull Instant createdAt,
            AssetRef source,
            AssetRef target,
            ResponsePlan plan,
            LookupClients lookupClients,
            @NotNull List<HistoryEntry> history) {}

    /**
     * 대량 조회의 기준을 넘은 IP(docs/design/lookup-incident.md). 수는 사건이 열려 있는 동안 늘어난다.
     *
     * @param total 기준을 넘은 IP의 수
     * @param clients 서로 다른 값을 많이 조회한 것부터 최대 {@link IncidentQueries#LOOKUP_CLIENT_LIMIT}개
     */
    record LookupClients(@NotNull int total, @NotNull List<LookupClient> clients) {}

    /**
     * @param client IPv4 주소 또는 IPv6 /64 네트워크
     * @param values 서로 다른 값의 수
     * @param exceededAt 기준을 처음 넘긴 요청의 시각
     * @param limitSeconds 넘은 기준의 시간
     * @param limitValues 넘은 기준의 값의 수. 이보다 많이 조회했다
     */
    record LookupClient(
            @NotNull String client,
            @NotNull long values,
            @NotNull long requests,
            @NotNull Instant exceededAt,
            @NotNull int limitSeconds,
            @NotNull int limitValues,
            @NotNull Instant lastAt) {}

    /**
     * 대응안. {@code raw}와 {@code analysis}는 {@code analyzer}가 쓴 값이다. 모델이 썼으면 신뢰하지 않는 값이다. 나머지는 control-plane이 정한 값이다.
     *
     * @param id 승인·반려 API의 대응안 ID
     * @param targetAssetId 검증할 때의 대상 자산
     * @param raw 받은 원문. 계약에 맞지 않을 수 있다
     * @param analysis 원문이 계약 스키마를 통과했을 때만 있다. 검증 규칙을 통과했다는 뜻은 아니다
     * @param change 승인하면 WAF에서 바꿀 것. 아직 정하지 않았거나 바꿀 것이 없으면 없다
     * @param networkChange 승인하면 네트워크 정책에서 바꿀 것. {@code change}와 함께 있지 않다
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record ResponsePlan(
            @NotNull UUID id,
            @NotNull Instant receivedAt,
            @NotNull Analyzer analyzer,
            String targetAssetId,
            @NotNull String raw,
            AnalysisResult analysis,
            RuleChange change,
            NetworkChange networkChange) {}

    /** 분석 결과를 쓴 쪽. */
    enum Analyzer {
        MODEL,
        /** 정해 둔 규칙(docs/design/rule-analysis.md). */
        RULES
    }

    enum RuleAction {
        /** 걸린 것을 로그에만 남긴다. */
        COUNT,
        BLOCK
    }

    /**
     * 승인하면 WAF 정책에서 바꿀 규칙. 모델이 아니라 control-plane이 WAF 로그로 정한다(docs/design/rule-planning.md).
     *
     * @param action 바꾼 뒤의 동작
     * @param keptRuleIds 사건의 요청에 걸렸지만 정상 요청에도 걸리거나 요청의 형태만 보는 것이라 차단하지 않는 규칙. 관측으로 내릴 때는 비어 있다
     * @param uncoveredRequests 규칙을 바꿔도 계속 통과하는 사건의 요청 수
     */
    record RuleChange(
            @NotNull RuleAction action,
            @NotNull List<String> ruleIds,
            @NotNull List<String> keptRuleIds,
            @NotNull int uncoveredRequests) {}

    /**
     * 승인하면 네트워크 정책에서 바꿀 출발지. 모델이 아니라 control-plane이 매트릭스로 정한다(docs/design/network-policy-response.md).
     *
     * @param destination 정책이 지키는 서비스
     * @param port 정책이 여는 TCP 포트
     * @param sourcesBefore 정할 때 정책이 허용하던 출발지. {@code network-role} 라벨의 값이다. 네임스페이스의 모든 Pod면 {@code *}, 값 하나로 고르지 않았으면 그 셀렉터다
     * @param sourcesAfter 바꾼 뒤 허용할 출발지. 모두 서비스 이름이다
     */
    record NetworkChange(
            @NotNull String policy,
            @NotNull String destination,
            @NotNull int port,
            @NotNull List<String> sourcesBefore,
            @NotNull List<String> sourcesAfter) {}

    /**
     * 감사 기록 한 줄.
     *
     * @param sequence 감사 기록의 행 ID. 같은 사건 안에서 클수록 나중이다
     * @param subjectType {@code incident} 또는 {@code response_plan}
     * @param reason 사람이 쓴 사유이거나 시스템이 남긴 설명이다
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record HistoryEntry(
            @NotNull long sequence,
            @NotNull Instant occurredAt,
            @NotNull String actor,
            @NotNull String action,
            @NotNull String subjectType,
            IncidentState fromState,
            IncidentState toState,
            String reason) {}
}
