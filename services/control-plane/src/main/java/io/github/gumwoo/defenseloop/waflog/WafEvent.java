package io.github.gumwoo.defenseloop.waflog;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Coraza 감사 로그와 AWS WAF 로그를 맞춘 내부 이벤트. 원본 필드와의 대응은 docs/design/waf-log-ingest.md에 있다.
 *
 * @param source 원본 로그 형식
 * @param sourceEventId 중복 판정 키(Coraza 트랜잭션 ID, AWS는 기록 줄의 SHA-256). source와 함께 중복을 가린다
 * @param occurredAt 요청 시각
 * @param testId 시험 ID 헤더 값. 없거나 시험 ID 형식이 아니면 null({@link #testIdOrNull})
 * @param action WAF가 요청에 내린 동작(ALLOW, BLOCK, CAPTCHA, CHALLENGE)
 * @param terminatingRuleId 요청을 끝낸 규칙. AWS는 기본 동작이면 {@code Default_Action}, 규칙 그룹이면 그룹을 가리키는 값이다. Coraza는
 *     차단하지 않았으면 null
 * @param terminatingRuleType AWS의 규칙 종류(REGULAR, GROUP, MANAGED_RULE_GROUP, RATE_BASED). Coraza는 null
 * @param terminatingGroupRuleId 규칙 그룹이 요청을 끝냈을 때 그룹 안에서 끝낸 규칙. 아니면 null
 * @param matchedRules 요청을 끝내지 않고 걸린 규칙(AWS Count 등, Coraza에서 차단 규칙이 아닌 규칙)
 * @param matchedData 규칙에 걸린 요청 값. 요청을 끝낸 규칙의 값도 있다. WAF가 값을 남기지 않은 규칙은 없다
 * @param rateBasedRules AWS가 평가한 속도 기반 규칙. 걸린 규칙만이 아니다
 * @param labels AWS 라벨. Coraza는 빈 목록
 * @param request 요청 요약. 값은 요청을 보낸 쪽이 쓴 문자열이다
 * @param accountHmac 토큰에 적힌 계정 번호의 해시({@link AccountTokens}). 읽지 못했으면 null
 * @param responseStatus 앱의 응답 코드. AWS WAF 로그에는 없어 null
 * @param webAclId AWS {@code webaclId}(필드 설명은 GUID, 문서 예시는 ARN). Coraza는 null
 */
public record WafEvent(
        WafLogFormat source,
        String sourceEventId,
        Instant occurredAt,
        String testId,
        String action,
        String terminatingRuleId,
        String terminatingRuleType,
        String terminatingGroupRuleId,
        List<MatchedRule> matchedRules,
        List<MatchedData> matchedData,
        List<RateBasedRule> rateBasedRules,
        List<String> labels,
        RequestSummary request,
        String accountHmac,
        Integer responseStatus,
        String webAclId) {

    /** 시험 요청과 로그를 잇는 헤더(소문자). 헤더 이름은 대소문자를 가리지 않는다. */
    static final String TEST_ID_HEADER = "x-defenseloop-test-id";

    static final String AUTHORIZATION_HEADER = "authorization";

    private static final Pattern TEST_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");

    public WafEvent {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(sourceEventId, "sourceEventId");
        Objects.requireNonNull(occurredAt, "occurredAt");
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(request, "request");
        matchedRules = List.copyOf(matchedRules);
        matchedData = List.copyOf(matchedData);
        rateBasedRules = List.copyOf(rateBasedRules);
        labels = List.copyOf(labels);
    }

    /**
     * 시험 ID 형식(영숫자로 시작하고 영숫자·점·밑줄·하이픈만, 128자 이하)이면 그 값을, 아니면 null. 이 헤더는 누구나 보낼 수 있다. 형식이 틀려도 이벤트는 남기고 시험
     * ID만 비운다. 아주 긴 값이 인덱스 크기 한도에 걸려 저장이 실패하는 일도 막는다.
     */
    static String testIdOrNull(String value) {
        return value != null && TEST_ID.matcher(value).matches() ? value : null;
    }

    /**
     * @param ruleId 규칙 ID
     * @param action 규칙의 동작(AWS COUNT, CAPTCHA, CHALLENGE). Coraza는 규칙별 동작을 남기지 않아 null
     * @param overriddenAction AWS 규칙 그룹 안의 규칙을 Count로 덮어썼을 때 원래 동작(예: BLOCK). 덮어쓰지 않았으면 null
     * @param ruleGroupId 규칙 그룹 안의 규칙이면 그룹 ID. 아니면 null
     */
    public record MatchedRule(String ruleId, String action, String overriddenAction, String ruleGroupId) {}

    /**
     * @param ruleId 규칙 ID. AWS 규칙 그룹이면 그룹 안의 규칙이고, 그룹 안에서 막은 규칙을 모르면 그룹을 가리키는 값이다
     * @param text WAF가 로그에 남긴 값. 요청을 보낸 쪽이 쓴 문자열이다. {@value #MAX_TEXT}자에서 자른다
     */
    public record MatchedData(String ruleId, String text) {

        /** Coraza가 값을 280바이트에서 자른다. AWS 문서에는 한도가 없어 같은 수로 맞춘다. */
        static final int MAX_TEXT = 280;

        public MatchedData {
            text = text.substring(0, Math.min(text.length(), MAX_TEXT));
        }
    }

    /**
     * @param ruleId 규칙 ID. 평가하지 못한 규칙이면 {@code NO_EVALUATION_PERFORMED}
     * @param name 규칙 이름
     * @param limitKey 묶는 기준(IP, FORWARDED_IP, CUSTOMKEYS, CONSTANT)
     * @param maxRateAllowed 기간 안에 허용하는 요청 수
     * @param evaluationWindowSec 세는 기간(초)
     */
    public record RateBasedRule(
            String ruleId, String name, String limitKey, Long maxRateAllowed, Long evaluationWindowSec) {}

    /**
     * @param method HTTP 메서드
     * @param path 쿼리를 뺀 경로
     * @param query 쿼리 문자열. 없으면 null
     * @param clientIp 요청한 쪽 IP
     */
    public record RequestSummary(String method, String path, String query, String clientIp) {}
}
