package io.github.gumwoo.defenseloop.response;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Check;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Result;
import io.github.gumwoo.defenseloop.response.Reverification.Decision;
import io.github.gumwoo.defenseloop.response.Reverification.Verdict;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** ledger-ingress를 고친 뒤의 판정. 표는 docs/design/network-policy-response.md에 있다. */
class NetworkReverificationTest {

    /**
     * 순서대로 orders→ledger(필수), web→ledger(금지), web→orders(필수), ledger→orders(금지)의 결과다. O는 열림, B는 막힘, U는 모름.
     */
    @ParameterizedTest
    @CsvSource({
        // 막았고 나머지는 그대로다
        "OOOB, OBOB, PASSED",
        // 이 목적지의 필수 통신이 끊겼다. 다른 것이 어떻든 되돌린다
        "OOOB, BBOB, ROLL_BACK",
        "OOOB, BOOB, ROLL_BACK",
        "OOOB, BUOB, ROLL_BACK",
        "OOOB, BBUU, ROLL_BACK",
        // 끊겼는지 아직 모른다
        "OOOB, UBOB, INCOMPLETE",
        "OOOB, OUOB, INCOMPLETE",
        "OOOB, OBUB, INCOMPLETE",
        "OOOB, OBOU, INCOMPLETE",
        "OOOB, OOOU, INCOMPLETE",
        // 위반이 그대로 열려 있거나, 필수 통신이 전에도 막혀 있었다
        "OOOB, OOOB, NEEDS_PERSON",
        "BOOB, BBOB, NEEDS_PERSON",
        "UOOB, BBOB, NEEDS_PERSON",
        // 고치지 않은 목적지가 나빠졌다. 되돌려도 풀리지 않는다
        "OOOB, OBBB, NEEDS_PERSON",
        "OOOB, OBOO, NEEDS_PERSON",
        // 전부터 있던 다른 문제나, 전을 몰라 견주지 못한 것은 막지 않는다
        "OOBB, OBBB, PASSED",
        "OOOO, OBOO, PASSED",
        "OOUB, OBBB, PASSED",
        "OOOU, OBOB, PASSED",
        // 다른 목적지가 나아진 것도 막지 않는다
        "OOBO, OBOB, PASSED",
        // 전에 이미 막혀 있던 위반(적용하기 전에 저절로 닫힘)
        "OBOB, OBOB, PASSED",
        "BBOB, OBOB, PASSED"
    })
    void decidesByComparingBeforeAndAfter(String before, String after, Decision decision) {
        assertThat(judge(before, after).decision()).isEqualTo(decision);
    }

    @Test
    void saysWhichConnectionDecidedIt() {
        assertThat(judge("OOOB", "BBOB").reason()).isEqualTo("재검증 실패: 열려 있던 필수 통신이 막힘(orders-to-ledger)");
        assertThat(judge("OOOB", "UBUB").reason())
                .isEqualTo("결과를 알 수 없는 통신이 있어 재검증하지 못함(orders-to-ledger, web-to-orders)");
        assertThat(judge("BOOB", "BOBB").reason())
                .isEqualTo("재검증에서 확인할 것이 남음: 막혀 있어야 할 통신이 아직 열려 있음(web-to-ledger),"
                        + " 필수 통신이 전부터 막혀 있음(orders-to-ledger), 고치지 않은 목적지의 통신이 나빠짐(web-to-orders)");
        assertThat(judge("OOOB", "OBOB").reason())
                .isEqualTo("재검증 통과: 필수 통신은 열려 있고 막혀 있어야 할 통신은 막힘(orders-to-ledger, web-to-ledger)");
        assertThat(judge("OBOB", "OBOB").reason()).endsWith(". 정책을 바꾸기 전부터 막혀 있어 정책이 켜졌는지는 확인하지 못함(web-to-ledger)");
        assertThat(judge("OOBU", "OBBB").reason())
                .endsWith(". 다른 목적지에 전부터 있던 문제(web-to-orders), 바꾸기 전의 결과를 몰라 견주지 못한 통신(ledger-to-orders)");
    }

    /** 정책이 켜졌다는 증거. 필수 통신, 다른 목적지, 전부터 막혀 있던 것은 세지 않는다. */
    @ParameterizedTest
    @CsvSource({
        "OOOB, OBOB, true",
        "OBOB, OBOB, false",
        "OOOB, OOOB, false",
        "OOOB, OUOB, false",
        "OUOB, OBOB, false",
        "OBOB, BBOB, false",
        "OBOO, OBOB, false"
    })
    void violationHasToCloseToShowThatThePolicyIsActive(String before, String after, boolean closed) {
        assertThat(NetworkReverification.closed("ledger", run(before), run(after)))
                .isEqualTo(closed);
    }

    /** 위반이 여럿이면 하나만 열려 있다가 막혀도 증거다. */
    @Test
    void oneOfSeveralViolationsIsEnough() {
        ConnectivityRun before = run(List.of(check("web", "ledger", false, 'O'), check("admin", "ledger", false, 'B')));
        ConnectivityRun after = run(List.of(check("web", "ledger", false, 'B'), check("admin", "ledger", false, 'B')));

        assertThat(NetworkReverification.closed("ledger", before, after)).isTrue();
    }

    private static Verdict judge(String before, String after) {
        return NetworkReverification.judge("ledger", run(before), run(after));
    }

    private static ConnectivityRun run(String results) {
        return run(List.of(
                check("orders", "ledger", true, results.charAt(0)),
                check("web", "ledger", false, results.charAt(1)),
                check("web", "orders", true, results.charAt(2)),
                check("ledger", "orders", false, results.charAt(3))));
    }

    private static ConnectivityRun run(List<Check> checks) {
        return new ConnectivityRun(UUID.randomUUID(), "matrix", Instant.EPOCH, Instant.EPOCH, checks);
    }

    private static Check check(String source, String destination, boolean allowed, char result) {
        return new Check(
                source + "-to-" + destination,
                source,
                destination,
                1,
                allowed,
                switch (result) {
                    case 'O' -> Result.OPEN;
                    case 'B' -> Result.BLOCKED;
                    default -> Result.UNKNOWN;
                },
                List.of());
    }
}
