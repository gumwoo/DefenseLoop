package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.execution.RuleActionChange;
import io.github.gumwoo.defenseloop.execution.RuleActionChange.Action;
import io.github.gumwoo.defenseloop.response.Replays.Outcome;
import io.github.gumwoo.defenseloop.waflog.RequestRules.Request;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 정책을 바꾸기 전과 켜진 뒤에 같은 요청을 보낸 결과를 견줘, 대응을 그대로 둘지 정한다. 규칙은 docs/design/reverification.md를 따른다.
 *
 * <p>WAF 로그만 본다. 응답 코드 403은 앱이 낸 것일 수도 있다.
 */
final class Reverification {

    enum Decision {
        PASSED,
        /** 바꾸기 전보다 나빠졌다. */
        ROLL_BACK,
        /** 나빠지지는 않았는데 바란 대로 되지 않았다. 정책은 그대로 둔다. */
        NEEDS_PERSON,
        /** 로그를 찾지 못한 요청이 있어 아직 알 수 없다. */
        INCOMPLETE
    }

    /** @param reason 감사 로그와 콘솔에 나오는 문구. 로그에서 온 값은 넣지 않는다 */
    record Verdict(Decision decision, String reason) {}

    private Reverification() {}

    /** @param before 정책을 바꾸기 전의 결과 */
    static Verdict judge(RuleActionChange change, Map<String, Outcome> before, Map<String, Outcome> after) {
        int missing = 0;
        int normal = 0;
        int normalNowBlocked = 0;
        int normalStillBlocked = 0;
        int attacks = 0;
        int attacksBlockedBefore = 0;
        int attacksBlockedAfter = 0;
        int attacksNowPassing = 0;
        int attacksReleased = 0;
        int attacksToStop = 0;
        int attacksNotStopped = 0;
        Set<String> untested = new HashSet<>(change.ruleIds());
        for (Map.Entry<String, Outcome> sent : before.entrySet()) {
            Request was = sent.getValue().logged();
            Outcome again = after.get(sent.getKey());
            Request is = again == null ? null : again.logged();
            if (was == null || is == null) {
                missing++;
                continue;
            }
            if (!sent.getValue().attack()) {
                normal++;
                normalNowBlocked += passed(was) && !passed(is) ? 1 : 0;
                normalStillBlocked += !passed(was) && !passed(is) ? 1 : 0;
                continue;
            }
            attacks++;
            attacksBlockedBefore += passed(was) ? 0 : 1;
            attacksBlockedAfter += passed(is) ? 0 : 1;
            if (!passed(was) && passed(is)) {
                // 관측으로 내린 규칙이 막던 요청이 통과하는 것은 승인한 변경 그대로다.
                if (change.action() == Action.COUNT && stoppedBy(was, change.ruleIds())) {
                    attacksReleased++;
                } else {
                    attacksNowPassing++;
                }
            }
            // 통과한 요청의 기록에는 걸린 규칙이 모두 남는다. 그래서 바꾸기 전 기록으로 이제 막혀야 할 요청을 안다.
            if (change.action() == Action.BLOCK && passed(was) && matches(was, change.ruleIds())) {
                attacksToStop++;
                attacksNotStopped += stoppedBy(is, change.ruleIds()) ? 0 : 1;
                untested.removeAll(was.matchedRuleIds());
            }
        }

        // 나빠진 것이 보이면 나머지 로그를 기다리지 않는다.
        List<String> worse = new ArrayList<>();
        if (normalNowBlocked > 0) {
            worse.add("통과하던 정상 요청 " + normalNowBlocked + "건이 막힘");
        }
        if (attacksNowPassing > 0) {
            worse.add("막히던 공격 요청 " + attacksNowPassing + "건이 통과함");
        }
        if (!worse.isEmpty()) {
            return new Verdict(Decision.ROLL_BACK, "재검증 실패: " + String.join(", ", worse));
        }
        if (missing > 0) {
            return new Verdict(Decision.INCOMPLETE, "요청 " + missing + "건의 WAF 로그를 찾지 못해 재검증하지 못함");
        }
        List<String> open = new ArrayList<>();
        if (normalStillBlocked > 0) {
            open.add("정상 요청 " + normalStillBlocked + "건이 바꾸기 전처럼 막힘");
        }
        if (attacksReleased > 0) {
            open.add("관측으로 내린 규칙이 막던 공격 요청 " + attacksReleased + "건이 통과함");
        }
        if (attacksNotStopped > 0) {
            open.add("바꾼 규칙에 걸리는 공격 요청 " + attacksNotStopped + "건을 그 규칙이 막지 않음");
        }
        if (change.action() == Action.BLOCK && attacksToStop == 0) {
            open.add("바꾼 규칙이 막는지 확인할 공격 요청이 세트에 없음");
        }
        if (!open.isEmpty()) {
            return new Verdict(Decision.NEEDS_PERSON, "재검증에서 확인할 것이 남음: " + String.join(", ", open));
        }
        String unproven = change.action() == Action.BLOCK && !untested.isEmpty()
                ? ". 바꾼 규칙 " + untested.size() + "개는 막는지 확인할 공격 요청이 세트에 없음"
                : "";
        return new Verdict(
                Decision.PASSED,
                "재검증 통과: 정상 요청 %d건 모두 통과, 공격 요청 %d건 가운데 차단 %d → %d건%s"
                        .formatted(normal, attacks, attacksBlockedBefore, attacksBlockedAfter, unproven));
    }

    private static boolean passed(Request request) {
        return request.action().equals("ALLOW");
    }

    /** 요청을 끝낸 규칙을 알 수 없으면(본문 한도 등) 이 규칙들이 막은 것으로 치지 않는다. */
    private static boolean stoppedBy(Request request, Set<String> ruleIds) {
        return !passed(request) && request.terminatingRuleId() != null && ruleIds.contains(request.terminatingRuleId());
    }

    private static boolean matches(Request request, Set<String> ruleIds) {
        return request.matchedRuleIds().stream().anyMatch(ruleIds::contains);
    }
}
