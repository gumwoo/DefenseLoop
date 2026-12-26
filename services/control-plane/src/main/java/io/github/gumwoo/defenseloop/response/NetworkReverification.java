package io.github.gumwoo.defenseloop.response;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Check;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Result;
import io.github.gumwoo.defenseloop.response.Reverification.Decision;
import io.github.gumwoo.defenseloop.response.Reverification.Verdict;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** 네트워크 정책을 바꾸기 전과 뒤에 매트릭스 전체를 시험한 결과를 견줘, 대응을 그대로 둘지 정한다. 규칙은 docs/design/network-policy-response.md를 따른다. */
final class NetworkReverification {

    private NetworkReverification() {}

    /**
     * 되돌리는 것은 이 목적지의 필수 통신이 끊겼을 때뿐이다. 되돌리면 막은 위반이 다시 열린다. 고친 정책은 이 목적지로 들어오는 통신만 막을 수 있어, 다른 목적지가 나빠진 것은 되돌려도
     * 풀리지 않는다.
     *
     * @param destination 정책을 고친 목적지
     * @param before 같은 매트릭스로 바꾸기 전에 시험한 결과
     */
    static Verdict judge(String destination, ConnectivityRun before, ConnectivityRun after) {
        Map<String, Result> was = before.checks().stream().collect(Collectors.toMap(Check::name, Check::result));
        List<Check> here = checksTo(destination, after);
        List<Check> others = after.checks().stream()
                .filter(it -> !it.destination().equals(destination))
                .toList();

        // 나빠진 것이 보이면 모르는 결과를 기다리지 않는다.
        String cut =
                names(here, it -> it.allowed() && it.result() == Result.BLOCKED && was.get(it.name()) == Result.OPEN);
        if (!cut.isEmpty()) {
            return new Verdict(Decision.ROLL_BACK, "재검증 실패: 열려 있던 필수 통신이 막힘(" + cut + ")");
        }
        String unknown = names(after.checks(), it -> it.result() == Result.UNKNOWN);
        if (!unknown.isEmpty()) {
            return new Verdict(Decision.INCOMPLETE, "결과를 알 수 없는 통신이 있어 재검증하지 못함(" + unknown + ")");
        }
        String left = list(
                "막혀 있어야 할 통신이 아직 열려 있음", names(here, Check::violation),
                "필수 통신이 전부터 막혀 있음", names(here, it -> it.allowed() && it.result() == Result.BLOCKED),
                "고치지 않은 목적지의 통신이 나빠짐",
                        names(others, it -> !asExpected(it, it.result()) && asExpected(it, was.get(it.name()))));
        if (!left.isEmpty()) {
            return new Verdict(Decision.NEEDS_PERSON, "재검증에서 확인할 것이 남음: " + left);
        }
        String notes = list(
                "정책을 바꾸기 전부터 막혀 있어 정책이 켜졌는지는 확인하지 못함",
                        closed(destination, before, after) ? "" : names(here, it -> !it.allowed()),
                "다른 목적지에 전부터 있던 문제",
                        names(others, it -> !asExpected(it, it.result()) && was.get(it.name()) == it.result()),
                "바꾸기 전의 결과를 몰라 견주지 못한 통신", names(others, it -> was.get(it.name()) == Result.UNKNOWN));
        return new Verdict(
                Decision.PASSED,
                "재검증 통과: 필수 통신은 열려 있고 막혀 있어야 할 통신은 막힘("
                        + names(here, it -> true)
                        + ")"
                        + (notes.isEmpty() ? "" : ". " + notes));
    }

    /** 이 목적지로 오는 위반 가운데 하나라도 열려 있다가 막혔는지. 정책이 켜졌다는 증거로 이것만 센다. 전부터 막혀 있던 것은 정책이 켜지지 않아도 막혀 있다. */
    static boolean closed(String destination, ConnectivityRun before, ConnectivityRun after) {
        Set<String> open = checksTo(destination, before).stream()
                .filter(Check::violation)
                .map(Check::name)
                .collect(Collectors.toSet());
        return checksTo(destination, after).stream()
                .anyMatch(it -> it.result() == Result.BLOCKED && open.contains(it.name()));
    }

    static List<Check> checksTo(String destination, ConnectivityRun run) {
        return run.checks().stream()
                .filter(it -> it.destination().equals(destination))
                .toList();
    }

    /** 매트릭스에 적은 이름이다. 프로브가 보낸 값은 넣지 않는다. */
    static String names(List<Check> checks, Predicate<Check> which) {
        return checks.stream().filter(which).map(Check::name).collect(Collectors.joining(", "));
    }

    private static boolean asExpected(Check check, Result result) {
        return result == (check.allowed() ? Result.OPEN : Result.BLOCKED);
    }

    /** @param pairs 문구와 통신 이름을 번갈아 적는다. 이름이 비면 뺀다 */
    private static String list(String... pairs) {
        return Stream.iterate(0, i -> i < pairs.length, i -> i + 2)
                .filter(i -> !pairs[i + 1].isEmpty())
                .map(i -> pairs[i] + "(" + pairs[i + 1] + ")")
                .collect(Collectors.joining(", "));
    }
}
