package io.github.gumwoo.defenseloop.execution;

import java.util.Collection;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Coraza가 읽는 규칙 파일. 차단으로 올린 CRS 규칙을 한 줄에 하나씩 적는다. 여기 없는 규칙은 관측이다.
 *
 * @param blockedRuleIds 오름차순
 */
record CorazaPolicy(SortedSet<String> blockedRuleIds) {

    /**
     * 요청을 탐지하는 CRS 규칙(파일 911~944)의 번호. 끝 세 자리가 100보다 작은 것은 단계를 건너뛰는 제어 규칙이라 뺀다. 제어 규칙을 차단으로 바꾸면 정상 요청까지 모두
     * 막힐 수 있다.
     */
    private static final Pattern RULE_ID = Pattern.compile("9(?:11|13|2[0-2]|3[0-4]|4[1-4])[1-9][0-9]{2}");

    /** 위 번호대에 섞여 있는 제어 규칙(pass, nolog). CRS를 올리면 CorazaAdapterContainerTest가 이 목록을 이미지의 규칙 파일과 대조한다. */
    private static final Set<String> CONTROL_RULES = Set.of("920539", "921170", "922140", "922150", "922160");

    private static final Pattern LINE = Pattern.compile("SecRuleUpdateActionById ([0-9]+) \"deny,status:403\"");

    static boolean canChange(Collection<String> ruleIds) {
        return ruleIds.stream().allMatch(id -> RULE_ID.matcher(id).matches() && !CONTROL_RULES.contains(id));
    }

    /** @return 이 클래스가 쓴 글자와 하나라도 다르면 빈 값. 손으로 고친 파일을 덮어쓰지 않게 한다 */
    static Optional<CorazaPolicy> parse(String file) {
        SortedSet<String> ids = new TreeSet<>();
        file.lines().map(LINE::matcher).filter(Matcher::matches).forEach(line -> ids.add(line.group(1)));
        CorazaPolicy policy = new CorazaPolicy(ids);
        return policy.render().equals(file) && canChange(ids) ? Optional.of(policy) : Optional.empty();
    }

    CorazaPolicy with(RuleActionChange change) {
        SortedSet<String> ids = new TreeSet<>(blockedRuleIds);
        switch (change.action()) {
            case BLOCK -> ids.addAll(change.ruleIds());
            case COUNT -> ids.removeAll(change.ruleIds());
        }
        return new CorazaPolicy(ids);
    }

    String render() {
        StringBuilder file = new StringBuilder();
        for (String id : blockedRuleIds) {
            file.append("SecRuleUpdateActionById ").append(id).append(" \"deny,status:403\"\n");
        }
        return file.toString();
    }
}
