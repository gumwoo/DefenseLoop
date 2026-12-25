package io.github.gumwoo.defenseloop.detection;

import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Check;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRun.Result;
import io.github.gumwoo.defenseloop.connectivity.ConnectivityRuns;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 네임스페이스 하나의 통신을 주기마다 시험하고, 허용되지 않은 통신이 열려 있으면 사건으로 만든다.
 *
 * <p>WAF 로그가 밀리면 {@link WafLogWatch}는 쉬지 않고 이어 읽으므로 스레드를 따로 쓴다.
 */
class NetworkWatch extends Watch {

    private static final Logger log = LoggerFactory.getLogger(NetworkWatch.class);

    private final ConnectivityRuns connectivity;
    private final NetworkIncidents incidents;
    private final Duration confirmAfter;

    /** 지난번 시험의 결과. 시험 이름마다 하나다. 앱이 뜬 뒤 처음이면 비어 있다. */
    private Map<String, Result> before = Map.of();

    /** @param confirmAfter 열린 것을 보고 다시 시험하기까지 기다리는 시간 */
    NetworkWatch(ConnectivityRuns connectivity, NetworkIncidents incidents, Duration interval, Duration confirmAfter) {
        super("network-watch", interval);
        this.connectivity = connectivity;
        this.incidents = incidents;
        this.confirmAfter = confirmAfter;
    }

    @Override
    void run() {
        try {
            ConnectivityRun run = connectivity.run();
            Instant since = run.startedAt();
            List<Check> confirmed = violations(run);
            if (!confirmed.isEmpty()) {
                // 막 뜬 Pod의 통신은 잠깐 정책을 비껴갈 수 있다. 한 번 더 봐서 같은 통신이 또 열려 있을 때만 위반으로 본다.
                List<String> seen = confirmed.stream().map(Check::name).toList();
                Thread.sleep(confirmAfter);
                run = connectivity.run();
                confirmed = violations(run).stream()
                        .filter(check -> seen.contains(check.name()))
                        .toList();
            }
            Map<String, Result> results = run.checks().stream().collect(Collectors.toMap(Check::name, Check::result));
            warnAboutUnknown(run);
            incidents.record(run, confirmed, since, !results.equals(before));
            before = results;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt(); // 앱이 꺼지는 중이다.
        }
    }

    private static List<Check> violations(ConnectivityRun run) {
        return run.checks().stream().filter(Check::violation).toList();
    }

    /** 모르는 채로 이어지면 위반이 있어도 사건이 생기지 않는다. 한 번은 Pod가 다시 뜨는 중일 수 있다. */
    private void warnAboutUnknown(ConnectivityRun run) {
        List<String> unknown = run.checks().stream()
                .filter(check -> check.result() == Result.UNKNOWN && before.get(check.name()) == Result.UNKNOWN)
                .map(check -> check.name() + check.attempts())
                .toList();
        if (!unknown.isEmpty()) {
            log.warn("{}의 통신을 시험하지 못하고 있다: {}", connectivity.assetId(), unknown);
        }
    }
}
