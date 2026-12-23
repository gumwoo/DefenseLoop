package io.github.gumwoo.defenseloop.evidence;

import java.util.Set;
import java.util.regex.Pattern;

/** WAF 로그에 적힌 규칙 ID가 무엇을 뜻하는지. CRS 규칙을 나누는 기준은 eval/label-guide.md 2-2절이다. */
public enum WafRuleKind {
    /** 요청 값에서 공격을 찾는 CRS 규칙. */
    CONTENT,
    /** 요청 값이 아니라 형태를 보는 CRS 규칙. 허용하지 않는 메서드 하나다. */
    POLICY,
    /** 요청을 탐지한 것이 아니다. */
    NOT_DETECTION,
    /** 아직 나누지 않은 규칙. AWS WAF의 규칙은 모두 여기 든다. */
    UNCLASSIFIED;

    private static final Pattern CONTENT_RULE = Pattern.compile("(?:913|93[0-4]|94[1-4])[0-9]{3}");

    private static final String METHOD_RULE = "911100";

    /** 949·959·980은 CRS가 걸린 규칙의 점수를 더해 판정하고 알리는 규칙이고, 200은 본문을 읽지 못했거나 인자가 너무 많다는 Coraza 이미지의 기본 규칙이다. */
    private static final Pattern NOT_DETECTING_RULE = Pattern.compile("(?:949|959|980|200)[0-9]{3}");

    /**
     * 앞의 둘은 어느 정책이 켜져 있는지 묻는 표지 요청에만 걸리는 규칙(Coraza는 deploy/overlays/local/coraza-run.sh, AWS는 execution의 AwsWafPolicy)이고,
     * 나머지는 아무 규칙도 요청을 끝내지 않았을 때 AWS가 규칙 ID 자리에 적는 값이다.
     */
    private static final Set<String> NOT_DETECTING_IDS = Set.of("10000", "defenseloop-policy-probe", "Default_Action");

    public static WafRuleKind of(String ruleId) {
        if (NOT_DETECTING_IDS.contains(ruleId)
                || NOT_DETECTING_RULE.matcher(ruleId).matches()) {
            return NOT_DETECTION;
        }
        if (ruleId.equals(METHOD_RULE)) {
            return POLICY;
        }
        return CONTENT_RULE.matcher(ruleId).matches() ? CONTENT : UNCLASSIFIED;
    }
}
