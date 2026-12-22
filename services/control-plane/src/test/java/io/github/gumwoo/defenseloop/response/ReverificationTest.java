package io.github.gumwoo.defenseloop.response;

import static io.github.gumwoo.defenseloop.response.Reverification.Decision.INCOMPLETE;
import static io.github.gumwoo.defenseloop.response.Reverification.Decision.NEEDS_PERSON;
import static io.github.gumwoo.defenseloop.response.Reverification.Decision.PASSED;
import static io.github.gumwoo.defenseloop.response.Reverification.Decision.ROLL_BACK;
import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.execution.RuleActionChange;
import io.github.gumwoo.defenseloop.execution.RuleActionChange.Action;
import io.github.gumwoo.defenseloop.response.Replays.Outcome;
import io.github.gumwoo.defenseloop.response.Reverification.Verdict;
import io.github.gumwoo.defenseloop.waflog.RequestRules.Request;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ReverificationTest {

    private static final RuleActionChange BLOCK = new RuleActionChange(Action.BLOCK, Set.of("942190", "942270"));
    private static final RuleActionChange COUNT = new RuleActionChange(Action.COUNT, Set.of("942100"));

    private final Map<String, Outcome> before = new HashMap<>();
    private final Map<String, Outcome> after = new HashMap<>();

    @Test
    void attackStoppedByAChangedRulePasses() {
        normal(passed("911100"), passed("911100"));
        attack(passed("942100", "942270"), blockedBy("942270"));
        attack(passed("941100"), passed("941100"));

        assertThat(judge(BLOCK))
                .isEqualTo(new Verdict(
                        PASSED, "재검증 통과: 정상 요청 1건 모두 통과, 공격 요청 2건 가운데 차단 0 → 1건. 바꾼 규칙 1개는 막는지 확인할 공격 요청이 세트에 없음"));
    }

    @Test
    void everyChangedRuleMatchedInTheSetIsNotMentioned() {
        normal(passed(), passed());
        attack(passed("942190"), blockedBy("942190"));
        attack(passed("942270"), blockedBy("942270"));

        assertThat(judge(BLOCK)).isEqualTo(new Verdict(PASSED, "재검증 통과: 정상 요청 1건 모두 통과, 공격 요청 2건 가운데 차단 0 → 2건"));
    }

    /** 막은 규칙이 무엇이든, 규칙을 알 수 없는 413이든, 정상 요청이 막힌 것은 같다. */
    @Test
    void normalRequestThatIsNowBlockedRollsBack() {
        normal(passed(), blockedBy("942270"));
        normal(passed(), blockedBy("920999"));
        normal(passed(), blockedBy(null));
        attack(passed("942270"), blockedBy("942270"));

        assertThat(judge(BLOCK)).isEqualTo(new Verdict(ROLL_BACK, "재검증 실패: 통과하던 정상 요청 3건이 막힘"));
    }

    @Test
    void attackThatIsNoLongerBlockedRollsBack() {
        normal(passed(), blockedBy("942270"));
        attack(blockedBy("941100"), passed("941100"));
        attack(passed("942270"), blockedBy("942270"));

        assertThat(judge(BLOCK)).isEqualTo(new Verdict(ROLL_BACK, "재검증 실패: 통과하던 정상 요청 1건이 막힘, 막히던 공격 요청 1건이 통과함"));
    }

    @Test
    void whatGotWorseIsEnoughEvenWithoutTheWholeLog() {
        normal(passed(), blockedBy("942270"));
        normal(passed(), null);

        assertThat(judge(BLOCK).decision()).isEqualTo(ROLL_BACK);
    }

    @Test
    void requestWithoutALogOnEitherSideIsNotGuessed() {
        normal(passed(), null);
        normal(null, passed());
        attack(passed("942270"), blockedBy("942270"));
        before.put("only-before", new Outcome(true, passed("942270")));

        assertThat(judge(BLOCK)).isEqualTo(new Verdict(INCOMPLETE, "요청 3건의 WAF 로그를 찾지 못해 재검증하지 못함"));
    }

    /** 되돌려도 나아지지 않는다. 그대로 두고 사람이 본다. */
    @Test
    void normalRequestThatWasAlreadyBlockedNeedsAPerson() {
        normal(blockedBy("941100"), blockedBy("941100"));
        attack(passed("942270"), blockedBy("942270"));

        assertThat(judge(BLOCK)).isEqualTo(new Verdict(NEEDS_PERSON, "재검증에서 확인할 것이 남음: 정상 요청 1건이 바꾸기 전처럼 막힘"));
    }

    /** 다른 규칙이 막은 것과 막은 규칙을 모르는 것은 바꾼 규칙이 막았다는 증거가 아니다. */
    @Test
    void attackNotStoppedByTheChangedRulesNeedsAPerson() {
        normal(passed(), passed());
        attack(passed("942270"), passed("942270"));
        attack(passed("942190"), blockedBy("920999"));
        attack(passed("942190"), blockedBy(null));
        attack(passed("942190"), blockedBy("942190"));

        assertThat(judge(BLOCK))
                .isEqualTo(new Verdict(NEEDS_PERSON, "재검증에서 확인할 것이 남음: 바꾼 규칙에 걸리는 공격 요청 3건을 그 규칙이 막지 않음"));
    }

    @Test
    void changeThatNoAttackInTheSetTouchesNeedsAPerson() {
        normal(passed("942270"), passed("942270"));
        attack(passed("941100"), passed("941100"));

        assertThat(judge(BLOCK)).isEqualTo(new Verdict(NEEDS_PERSON, "재검증에서 확인할 것이 남음: 바꾼 규칙이 막는지 확인할 공격 요청이 세트에 없음"));
    }

    /** 다른 규칙이 이미 막던 공격으로는 새로 올린 규칙이 막는지 알 수 없다. */
    @Test
    void attackThatWasAlreadyBlockedDoesNotProveTheChange() {
        normal(passed(), passed());
        attack(blockedBy("941100"), blockedBy("942270"));

        assertThat(judge(BLOCK).decision()).isEqualTo(NEEDS_PERSON);
    }

    @Test
    void falsePositiveThatPassesAfterLoweringTheRulePasses() {
        normal(blockedBy("942100"), passed("942100"));
        attack(blockedBy("942100"), blockedBy("942190"));

        assertThat(judge(COUNT)).isEqualTo(new Verdict(PASSED, "재검증 통과: 정상 요청 1건 모두 통과, 공격 요청 1건 가운데 차단 1 → 1건"));
    }

    /** 규칙을 내리면 그 규칙만 막던 공격은 통과한다. 되돌리면 정상 요청이 다시 막히므로 사람이 정한다. */
    @Test
    void attackReleasedByTheLoweredRuleNeedsAPerson() {
        normal(blockedBy("942100"), passed("942100"));
        attack(blockedBy("942100"), passed("942100"));

        assertThat(judge(COUNT)).isEqualTo(new Verdict(NEEDS_PERSON, "재검증에서 확인할 것이 남음: 관측으로 내린 규칙이 막던 공격 요청 1건이 통과함"));
    }

    @Test
    void attackThatAnotherRuleStoppedMustStillBeStoppedAfterLowering() {
        normal(blockedBy("942100"), passed("942100"));
        attack(blockedBy("941100"), passed("941100"));
        attack(blockedBy(null), passed());

        assertThat(judge(COUNT)).isEqualTo(new Verdict(ROLL_BACK, "재검증 실패: 막히던 공격 요청 2건이 통과함"));
    }

    private Verdict judge(RuleActionChange change) {
        return Reverification.judge(change, before, after);
    }

    private void normal(Request was, Request is) {
        add(false, was, is);
    }

    private void attack(Request was, Request is) {
        add(true, was, is);
    }

    private void add(boolean attack, Request was, Request is) {
        String id = "request-" + before.size();
        before.put(id, new Outcome(attack, was));
        after.put(id, new Outcome(attack, is));
    }

    private static Request passed(String... matched) {
        return new Request("ALLOW", null, Set.of(matched));
    }

    private static Request blockedBy(String ruleId) {
        return new Request("BLOCK", ruleId, Set.of());
    }
}
