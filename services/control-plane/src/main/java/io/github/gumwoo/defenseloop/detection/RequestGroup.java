package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.waflog.IncidentRequests.Ungrouped;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * 사건 하나로 묶는 기준. WAF 하나 안에서 이 값이 모두 같은 요청은 같은 사건이다.
 *
 * @param method 여러 경로를 모은 사건이면 null
 * @param pathPattern 숫자만 있는 조각을 {n}으로 바꾼 경로. 여러 경로를 모은 사건이면 null
 * @param blocked WAF가 요청을 통과시키지 않았으면 true
 * @param ruleIds 걸린 탐지 규칙. 오름차순
 */
record RequestGroup(String method, String pathPattern, boolean blocked, List<String> ruleIds) {

    /**
     * 요청 내용을 탐지하지 않는 Coraza 규칙. 949·959·980은 CRS가 걸린 규칙의 점수를 더해 판정하고 알리는 규칙이고, 200은 본문을 읽지 못했거나 인자가 너무 많다는 이미지의
     * 기본 규칙이다(eval/label-guide.md 2-2절).
     */
    private static final Pattern NOT_DETECTING_RULE = Pattern.compile("(?:949|959|980|200)[0-9]{3}");

    /**
     * 탐지가 아닌 것. 앞의 둘은 어느 정책이 켜져 있는지 묻는 표지 요청에만 걸리는 규칙(Coraza는 deploy/overlays/local/coraza-run.sh, AWS는
     * AwsWafPolicy)이고, 나머지는 아무 규칙도 요청을 끝내지 않았을 때 AWS가 규칙 ID 자리에 적는 값이다.
     */
    private static final Set<String> NOT_DETECTION = Set.of("10000", "defenseloop-policy-probe", "Default_Action");

    /** Host가 IP면 걸리는 CRS 규칙. */
    private static final String NUMERIC_HOST = "920350";

    private static final Pattern NUMBER = Pattern.compile("(?<=/)[0-9]+(?=/|$)");
    private static final Pattern NOT_PRINTABLE = Pattern.compile("[^\\x20-\\x7e]");

    private static final int METHOD_IN_TITLE = 20;
    private static final int PATH_IN_TITLE = 120;
    private static final int RULES_IN_TITLE = 3;

    /** @return 걸린 탐지 규칙이 없거나 표지 요청이면 빈 값 */
    static Optional<RequestGroup> of(Ungrouped request) {
        List<String> ruleIds = Stream.concat(
                        Stream.ofNullable(request.rules().terminatingRuleId()),
                        request.rules().matchedRuleIds().stream())
                .filter(id -> !NOT_DETECTION.contains(id)
                        && !NOT_DETECTING_RULE.matcher(id).matches())
                .distinct()
                .sorted()
                .toList();
        if (ruleIds.isEmpty() || isEarlyProbe(request, ruleIds)) {
            return Optional.empty();
        }
        String path = Objects.requireNonNullElse(request.path(), "");
        return Optional.of(new RequestGroup(
                Objects.requireNonNullElse(request.method(), ""),
                NUMBER.matcher(path).replaceAll("{n}"),
                !request.rules().action().equals("ALLOW"),
                ruleIds));
    }

    /**
     * 정책이 켜지기 전에 보낸 표지 요청(execution의 PolicyProbe)인지. 이때는 표지 규칙에 걸리지 않고, WAF를 IP로 부르면 Host 때문에 이 규칙에만 걸린다.
     *
     * <p>남이 보낸 같은 모양의 요청도 여기 해당한다. 표지 헤더로 가리면 누구나 그 헤더를 붙여 공격을 숨길 수 있어, 숨겨도 되는 모양 하나만 뺀다.
     */
    private static boolean isEarlyProbe(Ungrouped request, List<String> ruleIds) {
        return ruleIds.equals(List.of(NUMERIC_HOST))
                && "GET".equals(request.method())
                && "/".equals(request.path())
                && request.query() == null;
    }

    /** 통과 여부와 규칙은 같고 경로는 가리지 않는 묶음. */
    RequestGroup ofManyPaths() {
        return new RequestGroup(null, null, blocked, ruleIds);
    }

    /** 메서드와 경로는 요청을 보낸 쪽이 쓴 값이다. 제어 문자나 글자 방향을 바꾸는 문자가 화면에 섞이지 않게 하고 길이를 자른다. */
    String title() {
        String where = pathPattern == null
                ? "여러 경로"
                : shown(method, METHOD_IN_TITLE) + " " + shown(pathPattern, PATH_IN_TITLE);
        String rules = ruleIds.stream().limit(RULES_IN_TITLE).collect(Collectors.joining(", "));
        String more = ruleIds.size() > RULES_IN_TITLE ? " 외 " + (ruleIds.size() - RULES_IN_TITLE) + "개" : "";
        return "%s: %s 규칙 %s%s".formatted(blocked ? "WAF가 막은 요청" : "WAF를 통과한 요청", where, rules, more);
    }

    private static String shown(String value, int limit) {
        String printable = NOT_PRINTABLE.matcher(value).replaceAll("?");
        return printable.length() > limit ? printable.substring(0, limit) + "…" : printable;
    }
}
