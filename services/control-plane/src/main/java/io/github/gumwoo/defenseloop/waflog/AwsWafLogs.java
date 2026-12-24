package io.github.gumwoo.defenseloop.waflog;

import io.github.gumwoo.defenseloop.aws.AwsApiException;
import io.github.gumwoo.defenseloop.aws.AwsJsonApi;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.time.Duration;
import java.time.InstantSource;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import tools.jackson.databind.JsonNode;

/** AWS WAF의 로그. Web ACL이 로그를 보내는 CloudWatch Logs 로그 그룹에서 읽는다. */
final class AwsWafLogs implements WafLogSource {

    /**
     * 이쪽 시계와 AWS 시계가 다를 수 있는 최대. 로그를 지난 시간이 아니라 시각으로 물어야 해서 이만큼 앞부터 읽는다. 이보다 더 틀리면 AWS가 요청의 서명을 거절하므로, 로그가 없는
     * 것으로 잘못 보지 않는다.
     */
    private static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(5);

    /** AWS가 보통 최대라고 하는 10분에 여유를 더했다. 재검증이 로그를 기다리는 시간(max-log-wait)의 기본값과 같다. */
    private static final Duration MAX_DELAY = Duration.ofMinutes(15);

    /** 읽기 시작하는 시각이 이만큼 안에서 같으면 같은 요청의 로그를 다시 보러 온 것이다. */
    private static final Duration SAME_START = Duration.ofMinutes(1);

    /**
     * 페이지를 이어 읽을 때 호출 사이에 두는 간격. 한도는 계정마다 초당 10번이고 로그 수집과 재검증이 나눠 쓰므로, 하나가 절반까지만 쓴다. 읽는 쪽이 셋 이상이면 모두 합쳐 한도를 넘을 수 있다.
     *
     * <p>거절되면 그 차례가 끝나 다음 주기까지 쉬므로, 한도까지 빨리 부르는 것보다 이 편이 더 많이 읽는다.
     */
    static final Duration CALL_INTERVAL = Duration.ofMillis(200);

    private final String assetId;
    private final AwsJsonApi logs;
    private final String logGroup;
    private final Duration timeLimit;
    private final InstantSource clock;
    private final WafLogIngest ingest;

    /** 끝까지 읽지 못한 요청. 다음에 부르면 여기서 이어 읽는다. */
    private Map<String, Object> unfinished;

    /**
     * @param logGroup 이 Web ACL의 로그만 담는 로그 그룹의 이름
     * @param timeLimit 한 번 부를 때 이 시간이 지나면 다음 페이지를 읽지 않고 다음에 이어 읽는다
     */
    AwsWafLogs(
            String assetId,
            AwsJsonApi logs,
            String logGroup,
            Duration timeLimit,
            InstantSource clock,
            WafLogIngest ingest) {
        this.assetId = assetId;
        this.logs = logs;
        this.logGroup = logGroup;
        this.timeLimit = timeLimit;
        this.clock = clock;
        this.ingest = ingest;
    }

    @Override
    public String assetId() {
        return assetId;
    }

    @Override
    public WafLogFormat format() {
        return WafLogFormat.AWS_WAF;
    }

    @Override
    public Duration maxDelay() {
        return MAX_DELAY;
    }

    @Override
    public WafLogSource newReader() {
        return new AwsWafLogs(assetId, logs, logGroup, timeLimit, clock, ingest);
    }

    @Override
    public synchronized void collect(Duration period) {
        long started = System.nanoTime();
        long from = clock.instant().minus(period).minus(MAX_CLOCK_SKEW).toEpochMilli();
        Map<String, Object> request = unfinished;
        if (request == null || Math.abs(from - (long) request.get("startTime")) > SAME_START.toMillis()) {
            request = new HashMap<>(Map.of("logGroupName", logGroup, "startTime", from));
        }
        // 도중에 실패하면 다음에 그 자리에서 이어 읽는다.
        unfinished = request;
        while (true) {
            long called = System.nanoTime();
            JsonNode page = read(request);
            store(page.path("events"));
            // 빈 페이지에도 다음 페이지가 있을 수 있다. 끝은 nextToken이 없는 것으로만 안다.
            String next = page.path("nextToken").asString("");
            if (next.isEmpty()) {
                unfinished = null;
                return;
            }
            request.put("nextToken", next);
            // 멈추기 전에 기다린다. 부른 쪽이 바로 다시 불러도 간격이 지켜진다.
            waitUntil(called + CALL_INTERVAL.toNanos());
            if (System.nanoTime() - started >= timeLimit.toNanos()) {
                throw new WafLogUnfinishedException("WAF log has more pages than can be read in " + timeLimit);
            }
        }
    }

    private static void waitUntil(long nanoTime) {
        try {
            TimeUnit.NANOSECONDS.sleep(nanoTime - System.nanoTime());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted between WAF log pages", e);
        }
    }

    private JsonNode read(Map<String, Object> request) {
        try {
            return logs.call("FilterLogEvents", request);
        } catch (AwsApiException e) {
            // 토큰이 만료되는 등 요청 자체가 거절되면 다음에는 처음부터 읽는다. 호출이 몰려 거절된 것은 다시 보내면 된다.
            if (e.rejected() && !e.code().equals("ThrottlingException")) {
                unfinished = null;
            }
            throw e;
        }
    }

    /** 로그 이벤트 하나가 기록 하나다. */
    private void store(JsonNode events) {
        String lines = events.valueStream()
                .map(event -> event.path("message").asString(""))
                .collect(Collectors.joining("\n"));
        try {
            ingest.ingest(format(), new BufferedReader(new StringReader(lines)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
