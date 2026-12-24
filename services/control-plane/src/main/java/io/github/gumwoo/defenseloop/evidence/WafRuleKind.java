package io.github.gumwoo.defenseloop.evidence;

import java.util.Set;
import java.util.regex.Pattern;

/** WAF 로그에 적힌 규칙 ID가 무엇을 뜻하는지. CRS와 AWS 관리형 규칙을 나누는 기준은 eval/label-guide.md 2-2절이다. */
public enum WafRuleKind {
    /** 요청에 든 공격을 찾는 규칙. */
    CONTENT,
    /** 공격이 아니라 요청의 형태를 보는 규칙. CRS에서는 허용하지 않는 메서드 하나고, AWS에서는 크기·메서드·헤더·확장자를 보는 것이다. */
    POLICY,
    /** 요청을 탐지한 것이 아니다. */
    NOT_DETECTION,
    /** 아직 나누지 않은 규칙. 미니 스택에 넣지 않은 AWS 규칙 그룹의 규칙도 여기 든다. */
    UNCLASSIFIED;

    private static final Pattern CONTENT_RULE = Pattern.compile("(?:913|93[0-4]|94[1-4])[0-9]{3}");

    private static final String METHOD_RULE = "911100";

    /** 미니 스택에 넣은 관리형 규칙 그룹 4개(infra/terraform/mini-stack)의 규칙. 로그에는 그룹 안의 이름 그대로 남는다. */
    private static final Set<String> AWS_CONTENT_RULES = Set.of(
            "CrossSiteScripting_BODY",
            "CrossSiteScripting_COOKIE",
            "CrossSiteScripting_QUERYARGUMENTS",
            "CrossSiteScripting_URIPATH",
            "EC2MetaDataSSRF_BODY",
            "EC2MetaDataSSRF_COOKIE",
            "EC2MetaDataSSRF_QUERYARGUMENTS",
            "EC2MetaDataSSRF_URIPATH",
            "ExploitablePaths_URIPATH",
            "GenericLFI_BODY",
            "GenericLFI_QUERYARGUMENTS",
            "GenericLFI_URIPATH",
            "GenericRFI_BODY",
            "GenericRFI_QUERYARGUMENTS",
            "GenericRFI_URIPATH",
            "JavaDeserializationRCE_BODY",
            "JavaDeserializationRCE_HEADER",
            "JavaDeserializationRCE_QUERYSTRING",
            "JavaDeserializationRCE_URIPATH",
            "Log4JRCE_BODY",
            "Log4JRCE_HEADER",
            "Log4JRCE_QUERYSTRING",
            "Log4JRCE_URIPATH",
            "ReactJSRCE_BODY",
            "SQLiExtendedPatterns_BODY",
            "SQLiExtendedPatterns_HEADER",
            "SQLiExtendedPatterns_QUERYARGUMENTS",
            "SQLiExtendedPatterns_URIPATH",
            "SQLi_BODY",
            "SQLi_COOKIE",
            "SQLi_QUERYARGUMENTS",
            "SQLi_URIPATH",
            "UNIXShellCommandsVariables_BODY",
            "UNIXShellCommandsVariables_HEADER",
            "UNIXShellCommandsVariables_QUERYSTRING",
            "UserAgent_BadBots_HEADER");

    /** infra/terraform/mini-stack/request-form-rules.json과 같다. */
    private static final Set<String> AWS_POLICY_RULES = Set.of(
            "NoUserAgent_HEADER",
            "SizeRestrictions_QUERYSTRING",
            "SizeRestrictions_Cookie_HEADER",
            "SizeRestrictions_BODY",
            "SizeRestrictions_URIPATH",
            "RestrictedExtensions_URIPATH",
            "RestrictedExtensions_QUERYARGUMENTS",
            "Host_localhost_HEADER",
            "PROPFIND_METHOD");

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
        if (ruleId.equals(METHOD_RULE) || AWS_POLICY_RULES.contains(ruleId)) {
            return POLICY;
        }
        return CONTENT_RULE.matcher(ruleId).matches() || AWS_CONTENT_RULES.contains(ruleId) ? CONTENT : UNCLASSIFIED;
    }

    /**
     * 내용 규칙 하나가 요청을 끝냈는지. 이때는 함께 걸린 다른 규칙이 없었어도 막혔다. 점수로 막는 CRS는 끝낸 규칙이 949110이라 여기에 들지 않는다.
     *
     * @param terminatingRuleId 요청을 끝낸 규칙. 없으면 null
     */
    public static boolean stoppedByContentRule(String terminatingRuleId) {
        return terminatingRuleId != null && of(terminatingRuleId) == CONTENT;
    }
}
