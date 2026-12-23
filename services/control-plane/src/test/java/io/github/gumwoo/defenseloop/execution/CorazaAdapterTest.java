package io.github.gumwoo.defenseloop.execution;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.gumwoo.defenseloop.execution.RuleActionChange.Action;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/** 정책을 읽고 쓰는 규칙(docs/design/waf-adapter.md). WAF 반영은 CorazaAdapterContainerTest가 본다. */
class CorazaAdapterTest {

    private static final RuleActionChange BLOCK_SQLI = new RuleActionChange(Action.BLOCK, Set.of("942100"));

    private final ConfigMapApi api = new ConfigMapApi(data -> {});
    private final WafAdapter adapter = new CorazaAdapter(
            "asset-coraza",
            api.client(),
            RestClient.create("http://localhost:9"),
            URI.create("http://localhost:9"),
            "lab",
            "coraza-policy");

    @AfterEach
    void stop() {
        api.close();
    }

    @Test
    void appliesOnTopOfCurrentPolicy() {
        PolicySnapshot first = applied(adapter.apply(adapter.read(), BLOCK_SQLI));
        PolicySnapshot second =
                applied(adapter.apply(first, new RuleActionChange(Action.BLOCK, Set.of("941110", "930100"))));

        assertThat(api.data()).isEqualTo(Map.of("defenseloop.conf", """
                        SecRuleUpdateActionById 930100 "deny,status:403"
                        SecRuleUpdateActionById 941110 "deny,status:403"
                        SecRuleUpdateActionById 942100 "deny,status:403"
                        """));
        assertThat(second).isEqualTo(adapter.read());

        applied(adapter.apply(second, new RuleActionChange(Action.COUNT, Set.of("941110", "930100"))));
        assertThat(adapter.read().sha256()).isEqualTo(first.sha256());
    }

    /** 쓴 결과를 모를 때 지금 정책이 우리가 쓰려던 것인지 이 해시로 가린다. 쓰기 전에 계산한 값과 읽은 값이 다르면 가릴 수 없다. */
    @Test
    void previewTellsTheHashOfThePolicyThatIsWritten() {
        PolicySnapshot base = adapter.read();
        List<RuleActionChange> changes = List.of(
                BLOCK_SQLI,
                new RuleActionChange(Action.BLOCK, Set.of("941110", "930100")),
                new RuleActionChange(Action.COUNT, Set.of("941110", "930100", "942100")));
        for (RuleActionChange change : changes) {
            Preview preview = adapter.preview(base, change);
            assertThat(adapter.read()).isEqualTo(base); // 쓰지 않는다.

            applied(adapter.apply(base, change));

            assertThat(preview).isEqualTo(new Preview.Target(adapter.read().sha256()));
            base = adapter.read();
        }
        assertThat(adapter.preview(base, new RuleActionChange(Action.BLOCK, Set.of("949110"))))
                .isEqualTo(new Preview.NotApplicable("동작을 바꿀 수 없는 규칙 번호가 있음"));
    }

    /** 모두 관측인 정책은 하나뿐이어야 한다. 빈 파일이 남으면 처음 상태와 해시가 달라진다. */
    @Test
    void movingTheLastRuleBackToCountIsTheInitialPolicy() {
        PolicySnapshot initial = adapter.read();
        PolicySnapshot blocking = applied(adapter.apply(initial, BLOCK_SQLI));

        PolicySnapshot counting =
                applied(adapter.apply(blocking, new RuleActionChange(Action.COUNT, Set.of("942100"))));

        assertThat(counting.sha256()).isEqualTo(initial.sha256());
        assertThat(api.data()).isEmpty();
    }

    @Test
    void tellsWhichRulesOfAPolicyAreBlocking() {
        PolicySnapshot initial = adapter.read();
        assertThat(adapter.blockedRules(initial)).contains(Set.of());

        PolicySnapshot blocking =
                applied(adapter.apply(initial, new RuleActionChange(Action.BLOCK, Set.of("941110", "930100"))));

        assertThat(adapter.blockedRules(blocking)).contains(Set.of("941110", "930100"));
        assertThat(adapter.blockedRules(initial)).contains(Set.of());
    }

    @Test
    void doesNotGuessTheRulesOfAPolicyItDidNotWrite() {
        api.replace(Map.of("defenseloop.conf", "SecRuleRemoveById 942100\n"));
        assertThat(adapter.blockedRules(adapter.read())).isEmpty();

        api.replace(Map.of("other.conf", ""));
        assertThat(adapter.blockedRules(adapter.read())).isEmpty();
    }

    @Test
    void onlyDetectionRulesCanChange() {
        PolicySnapshot policy = adapter.read();
        assertThat(adapter.canChange(policy, "942100")).isTrue();
        for (String rule : new String[] {"949110", "942011", "920539", "10000", "942100\n"}) {
            assertThat(adapter.canChange(policy, rule)).as(rule).isFalse();
        }
    }

    @Test
    void sameContentHasSameHashWhateverTheOrder() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("b", "2");
        files.put("a", "1");
        api.replace(files);
        PolicySnapshot before = adapter.read();
        api.replace(new TreeMap<>(files));

        assertThat(adapter.read().sha256()).isEqualTo(before.sha256());
        assertThat(adapter.read().lockToken()).isNotEqualTo(before.lockToken());
    }

    @Test
    void doesNotApplyOverSomeoneElsesChange() {
        PolicySnapshot base = adapter.read();
        applied(adapter.apply(base, BLOCK_SQLI));
        Map<String, String> others = api.data();

        assertThat(adapter.apply(base, new RuleActionChange(Action.BLOCK, Set.of("941110"))))
                .isInstanceOf(ChangeResult.Conflict.class);
        assertThat(api.data()).isEqualTo(others);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "SecRuleEngine Off\n",
                "SecRuleUpdateActionById 942100 \"deny,status:403\"", // 줄바꿈 없음
                "SecRuleUpdateActionById 949110 \"deny,status:403\"\n", // 실행기가 바꾸지 않는 규칙
                "SecRuleUpdateActionById 942100 \"deny,status:403\"\nSecRuleUpdateActionById 930100 \"deny,status:403\"\n"
            })
    void doesNotOverwriteWhatItDidNotWrite(String file) {
        Map<String, String> byHand = Map.of("defenseloop.conf", file);
        api.replace(byHand);

        assertThat(adapter.apply(adapter.read(), BLOCK_SQLI)).isInstanceOf(ChangeResult.NotApplicable.class);
        assertThat(api.data()).isEqualTo(byHand);
    }

    @Test
    void doesNotApplyWhenAnotherFileIsInThePolicy() {
        api.replace(Map.of("other.conf", ""));

        assertThat(adapter.apply(adapter.read(), BLOCK_SQLI)).isInstanceOf(ChangeResult.NotApplicable.class);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "949110", // 점수로 막는 규칙
                "942011", // 단계를 건너뛰는 제어 규칙
                "920539", // JSON 요청마다 걸리는 제어 규칙
                "10000", // 표지 요청 규칙
                "942100 \"pass\"\nSecRuleEngine Off\n#",
                "942100\n",
                "SQLi_QUERYARGUMENTS"
            })
    void rejectsRulesThatAreNotDetectionRules(String ruleId) {
        RuleActionChange change = new RuleActionChange(Action.BLOCK, Set.of("942100", ruleId));

        assertThat(adapter.apply(adapter.read(), change)).isInstanceOf(ChangeResult.NotApplicable.class);
        assertThat(api.data()).isEmpty();
    }

    @Test
    void rollsBackToExactlyWhatWasThere() {
        PolicySnapshot empty = adapter.read();
        PolicySnapshot first = applied(adapter.apply(empty, BLOCK_SQLI));
        PolicySnapshot second = applied(adapter.apply(first, new RuleActionChange(Action.BLOCK, Set.of("941110"))));

        PolicySnapshot restored = applied(adapter.rollback(second, first));
        assertThat(restored.sha256()).isEqualTo(first.sha256());

        assertThat(applied(adapter.rollback(restored, empty)).sha256()).isEqualTo(empty.sha256());
        assertThat(api.data()).isEmpty();
    }

    @Test
    void rollsBackWhenOnlyTheVersionMoved() {
        PolicySnapshot before = adapter.read();
        PolicySnapshot applied = applied(adapter.apply(before, BLOCK_SQLI));
        api.replace(api.data()); // 라벨처럼 정책 내용이 아닌 것만 바뀐 경우

        assertThat(adapter.rollback(applied, before)).isInstanceOf(ChangeResult.Applied.class);
    }

    /** 되돌린 뒤 응답을 받지 못했거나 워커가 바뀌어 다시 부른 경우. 다른 쪽의 변경으로 보면 끝난 롤백이 사람에게 넘어간다. */
    @Test
    void rollingBackAgainSucceedsWithoutWriting() {
        PolicySnapshot before = adapter.read();
        PolicySnapshot applied = applied(adapter.apply(before, BLOCK_SQLI));
        PolicySnapshot restored = applied(adapter.rollback(applied, before));

        assertThat(applied(adapter.rollback(applied, before))).isEqualTo(restored);
    }

    /** 409만 Conflict다. 권한이나 요청 모양이 틀린 것을 다른 변경이 끼어든 것으로 보면 안 된다. */
    @ParameterizedTest
    @ValueSource(ints = {400, 401, 403, 404, 422, 500})
    void otherFailuresAreNotConflicts(int status) {
        PolicySnapshot base = adapter.read();
        api.failPatchWith(status);

        assertThatThrownBy(() -> adapter.apply(base, BLOCK_SQLI)).isInstanceOf(RestClientResponseException.class);
    }

    /** Kubernetes API가 아닌 곳이 200으로 답한 경우. 버전 없이 쓰면 잠금이 걸리지 않는다. */
    @Test
    void rejectsPolicyWithoutVersion() {
        assertThatThrownBy(() -> new PolicySnapshot("{}", "")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void doesNotRollBackSomeoneElsesChange() {
        PolicySnapshot before = adapter.read();
        PolicySnapshot applied = applied(adapter.apply(before, BLOCK_SQLI));
        Map<String, String> others = Map.of("defenseloop.conf", "# 사람이 고침\n");
        api.replace(others);

        assertThat(adapter.rollback(applied, before)).isInstanceOf(ChangeResult.Conflict.class);
        assertThat(adapter.verify(applied)).isEqualTo(Propagation.CHANGED);
        assertThat(api.data()).isEqualTo(others);
    }

    private static PolicySnapshot applied(ChangeResult result) {
        assertThat(result).isInstanceOf(ChangeResult.Applied.class);
        return ((ChangeResult.Applied) result).current();
    }
}
