package io.github.gumwoo.defenseloop.execution;

import java.util.Objects;
import java.util.Set;

/**
 * 규칙의 동작을 관측(COUNT)과 차단(BLOCK) 사이에서 바꾸는 변경분.
 *
 * @param ruleIds 바꿀 규칙. Coraza는 CRS 규칙 번호, AWS WAF는 관리형 규칙 이름이다
 */
public record RuleActionChange(Action action, Set<String> ruleIds) {

    public enum Action {
        /** 걸린 것을 로그에만 남긴다. */
        COUNT,
        BLOCK
    }

    public RuleActionChange {
        Objects.requireNonNull(action, "action");
        ruleIds = Set.copyOf(ruleIds);
        if (ruleIds.isEmpty()) {
            throw new IllegalArgumentException("change without rules");
        }
    }
}
